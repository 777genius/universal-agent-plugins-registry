#!/usr/bin/env python3
"""Build a bounded static index of public Agent Plugins 1.0 packages.

Package repositories are treated as inert data. Discovery resolves every
candidate to an immutable default-head commit, fetches only its package tree,
and validates local vendored schemas without executing package content.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

import jsonschema

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.build_bridges import BridgeError, GIT_MODES, LFS_HEADER, PinnedRepository, git, portable_path
from scripts.build_registry import directory_tree_digest, digest_bytes, read_json
from scripts.discovery_checkpoint import CheckpointYield, DiscoveryCheckpoint, PackageCheckpointYield, WorkBudget, atomic_json
from scripts.directory_publication import (
    PublicationError,
    canonical_json,
    format_timestamp,
    parse_timestamp,
    read_json as read_bounded_json,
    sha256_digest,
    validate_with_schema,
)


ROOT = Path(__file__).resolve().parents[1]
PLUGIN_SCHEMA = ROOT / "schemas" / "1.0.0" / "plugin.schema.json"
MCP_SCHEMA = ROOT / "schemas" / "1.0.0" / "mcp.schema.json"
DIRECTORY_SOURCE = ROOT / "registry" / "directory.json"
SEARCH_SCHEMA = ROOT / "schemas" / "discovery-search.schema.json"
SNAPSHOT_SCHEMA = ROOT / "schemas" / "discovery-snapshot.schema.json"
SCHEMA_URI = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"
# ChatGPT requires a separately registered and reviewed app binding. Static
# Agent Plugins conformance alone cannot prove that binding, so unreviewed
# Discovery records deliberately exclude ChatGPT until Directory promotion.
PORTABLE_CLIENTS = ["codex", "cursor", "copilot", "vscode", "kiro"]
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REPOSITORY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9][A-Za-z0-9._-]*$")
# Keep package-path filtering in lockstep with discovery-search.schema.json.
# Generic portable paths may contain characters which the public Discovery
# contract intentionally excludes; reject those hits individually before the
# final candidate schema check can fail the whole scan.
DISCOVERY_PACKAGE_PATH_RE = re.compile(r"^(?:|[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*)$")
MIN_AVAILABLE_RECORDS_FOR_DROP_GUARD = 20
MAX_FILES = 5_000
MAX_FILE_BYTES = 16 << 20
MAX_TREE_BYTES = 64 << 20
MAX_RECORDS = 10_000
MAX_API_BYTES = 8 << 20
MAX_PREVIOUS_SNAPSHOT_BYTES = 16 << 20
# Retry delays remain bounded even when GitHub returns an invalid or hostile
# rate-limit hint. This is deliberately large enough for secondary-limit
# windows such as the 75-second delay observed in production.
MAX_GITHUB_RETRY_DELAY_SECONDS = 120
MAX_GITHUB_SERVER_RETRY_DELAY_SECONDS = 30
# Keep the established retry budget for ordinary API and GraphQL requests.
MAX_GITHUB_REQUEST_ATTEMPTS = 12
# A production code-search partition remained rate-limited through eleven
# retries despite honoring bounded 60-120 second hints. Give code search one
# larger but still finite retry window; the overall scan deadline remains the
# upper bound on how long the job can wait.
MAX_CODE_SEARCH_REQUEST_ATTEMPTS = 24
CODE_SEARCH_REQUEST_INTERVAL_SECONDS = 6.5
REPOSITORY_GRAPHQL_BATCH = 50
SEARCH_STABILITY_ATTEMPTS = 3
SEARCH_PARTITION_MAX = 90
# Lower bounds of the manifest size bands one discover run may start from. They
# are spaced by observed result density so that rotating the start reaches every
# band within len() days. Spacing affects only scan order, never coverage.
SEARCH_BAND_STARTS = (0, 257, 385, 449, 513, 577, 641, 705, 769, 897, 1025, 1153, 1281, 1537, 1793, 2049, 4097)
DEFAULT_REPOSITORY_WORKERS = 8
MAX_REPOSITORY_WORKERS = 16
MAX_DIAGNOSTIC_ERROR_CHARS = 4096


class DiscoveryError(Exception):
    pass


class DiscoveryInputLimitError(DiscoveryError):
    """A selected tree was refused before acquiring oversized blob contents."""


class ProgressReporter:
    """Emit only explicit operational fields, outside all signed artifacts."""

    def __init__(self, *, stream=None, monotonic=None):  # noqa: ANN001
        self.stream = stream if stream is not None else sys.stderr
        self.monotonic = monotonic or time.monotonic
        self.started_at = self.monotonic()
        self.lock = threading.Lock()

    def __call__(self, event: str, **fields: Any) -> None:
        with self.lock:
            line = json.dumps({
                "event": event, "elapsed_seconds": round(self.monotonic() - self.started_at, 3),
                **fields,
            }, sort_keys=True)
            try:
                print(line, file=self.stream, flush=True)
            except (OSError, ValueError):
                # Progress is best-effort: a closed/broken stderr must not
                # change candidate completeness or signed artifact bytes.
                pass


class GitHubHTTPError(DiscoveryError):
    def __init__(self, status: int, path: str, detail: str):
        super().__init__(f"GitHub API {path} failed with HTTP {status}: {detail}")
        self.status = status


def require(condition: bool, message: str) -> None:
    if not condition:
        raise DiscoveryError(message)


def _bounded_nonnegative_integer(value: str | None, maximum: int) -> int:
    if value is None or re.fullmatch(r"[0-9]+", value.strip()) is None:
        return 0
    digits = value.strip().lstrip("0") or "0"
    limit = str(maximum)
    if len(digits) > len(limit) or (len(digits) == len(limit) and digits > limit):
        return maximum
    return int(digits)


def normalized_path(value: str) -> str:
    value = value.strip("/")
    if not value:
        return ""
    path = portable_path(value, "package path")
    return path.as_posix()


def record_identity(repository: str, package_path: str) -> str:
    return repository.casefold() + "\x00" + normalized_path(package_path).casefold()


def discovery_slug(repository: str, package_path: str) -> str:
    slug = "discovery:" + repository.casefold()
    if package_path:
        slug += "//" + package_path
    return slug


class SameOriginRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, origin: str):
        super().__init__()
        self.origin = urllib.parse.urlsplit(origin)

    def redirect_request(self, request, file_pointer, code, message, headers, new_url):  # noqa: ANN001
        target = urllib.parse.urlsplit(new_url)
        require(
            target.scheme == self.origin.scheme and target.netloc == self.origin.netloc,
            "GitHub API attempted a cross-origin redirect",
        )
        return super().redirect_request(request, file_pointer, code, message, headers, new_url)


class GitHubAPI:
    def __init__(self, token: str, *, search_monotonic=None, search_sleep=None,
                 progress: ProgressReporter | None = None, work_budget: WorkBudget | None = None):  # noqa: ANN001
        require(bool(token), "GITHUB_TOKEN is required")
        self.token = token
        self.origin = "https://api.github.com"
        self.opener = urllib.request.build_opener(SameOriginRedirect(self.origin))
        self._search_monotonic = search_monotonic or time.monotonic
        self._search_sleep = search_sleep or time.sleep
        self._search_lock = threading.Lock()
        self._last_search_request_at: float | None = None
        self.progress = progress or (lambda *args, **kwargs: None)
        self.work_budget = work_budget

    def _check_budget(self):
        if self.work_budget:
            self.work_budget.check()

    def _wait(self, seconds, sleep):
        if self.work_budget:
            self.work_budget.wait(seconds, sleep)
        else:
            sleep(seconds)

    def _pace_code_search(self) -> None:
        if self._last_search_request_at is not None:
            deadline = self._last_search_request_at + CODE_SEARCH_REQUEST_INTERVAL_SECONDS
            delay = deadline - self._search_monotonic()
            if delay > 0:
                self._wait(delay, self._search_sleep)
        self._last_search_request_at = self._search_monotonic()

    def _request(self, path: str, parameters: dict[str, object] | None = None,
                 payload: dict[str, object] | None = None) -> dict[str, Any]:
        query = "" if not parameters else "?" + urllib.parse.urlencode(parameters)
        url = self.origin + "/" + path.lstrip("/") + query
        encoded = None if payload is None else json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        code_search = path.lstrip("/") == "search/code"
        endpoint = "code_search" if code_search else "graphql" if path == "graphql" else "other"
        max_attempts = MAX_CODE_SEARCH_REQUEST_ATTEMPTS if code_search else MAX_GITHUB_REQUEST_ATTEMPTS
        for attempt in range(max_attempts):
            self._check_budget()
            request = urllib.request.Request(url, headers={
                "Accept": "application/vnd.github+json",
                "Authorization": "Bearer " + self.token,
                "Content-Type": "application/json",
                "User-Agent": "universal-agent-plugins-discovery/1",
                "X-GitHub-Api-Version": "2022-11-28",
            }, data=encoded, method="POST" if encoded is not None else "GET")
            try:
                if code_search:
                    with self._search_lock:
                        self._pace_code_search()
                        self._check_budget()
                        with self.opener.open(request, timeout=30) as response:
                            body = response.read(MAX_API_BYTES + 1)
                else:
                    self._check_budget()
                    with self.opener.open(request, timeout=30) as response:
                        body = response.read(MAX_API_BYTES + 1)
                require(len(body) <= MAX_API_BYTES, f"GitHub response exceeds {MAX_API_BYTES} bytes")
                value = json.loads(body.decode("utf-8"))
                require(isinstance(value, dict), "GitHub response must be an object")
                return value
            except urllib.error.HTTPError as error:
                try:
                    detail = error.read(4096).decode("utf-8", "replace")
                except OSError as body_error:
                    detail = f"<unable to read response body: {type(body_error).__name__}>"
                if (
                    error.code not in {403, 429, 500, 502, 503, 504}
                    or attempt + 1 == max_attempts
                ):
                    raise GitHubHTTPError(error.code, path, detail) from error
                secondary_limit = error.code in {403, 429}
                delay_cap = (
                    MAX_GITHUB_RETRY_DELAY_SECONDS
                    if secondary_limit
                    else MAX_GITHUB_SERVER_RETRY_DELAY_SECONDS
                )
                reset = error.headers.get("X-RateLimit-Reset")
                retry_after = error.headers.get("Retry-After")
                delay = _bounded_nonnegative_integer(retry_after, delay_cap)
                now = int(time.time())
                reset_at = _bounded_nonnegative_integer(reset, now + delay_cap - 1)
                if reset_at:
                    delay = max(delay, reset_at - now + 1)
                if secondary_limit:
                    match = re.search(
                        r"try again in\s+([0-9]+(?:\.[0-9]+)?)s\b",
                        detail,
                        flags=re.IGNORECASE,
                    )
                    if match:
                        seconds, point, fraction = match.group(1).partition(".")
                        message_delay = _bounded_nonnegative_integer(seconds, delay_cap)
                        if message_delay < delay_cap and point and fraction.strip("0"):
                            message_delay += 1
                        delay = max(delay, message_delay)
                delay = max(1, min(delay, delay_cap))
                self.progress("http_retry", endpoint=endpoint, attempt=attempt + 1,
                              status=error.code, delay_seconds=delay)
                self._wait(delay, time.sleep)
            except (OSError, UnicodeError, json.JSONDecodeError) as error:
                if attempt + 1 == max_attempts:
                    raise DiscoveryError(f"GitHub API {path} failed: {error}") from error
                delay = min(attempt + 1, 5)
                self.progress("transport_retry", endpoint=endpoint, attempt=attempt + 1,
                              error_type=type(error).__name__, delay_seconds=delay)
                self._wait(delay, time.sleep)
        raise DiscoveryError(f"GitHub API {path} exhausted retries")

    def get(self, path: str, parameters: dict[str, object] | None = None) -> dict[str, Any]:
        return self._request(path, parameters=parameters)

    def graphql(self, query: str, variables: dict[str, object]) -> dict[str, Any]:
        response = self._request("graphql", payload={"query": query, "variables": variables})
        errors = response.get("errors")
        data = response.get("data")
        require(isinstance(data, dict), f"GitHub GraphQL returned invalid data: {data!r}")
        if errors:
            require(isinstance(errors, list), "GitHub GraphQL errors must be an array")
            for error in errors:
                path = error.get("path") if isinstance(error, dict) else None
                require(
                    isinstance(error, dict)
                    and error.get("type") == "NOT_FOUND"
                    and isinstance(path, list)
                    and bool(path)
                    and isinstance(path[0], str)
                    and re.fullmatch(r"r[0-9]+", path[0]) is not None,
                    f"GitHub GraphQL returned errors: {errors!r}",
                )
        return data


def partition_query(base: str, minimum: int, maximum: int) -> str:
    return f"{base} size:{minimum}..{maximum}"


def search_code_page(api: GitHubAPI, query: str, page: int, work_budget=None) -> dict[str, Any]:
    if work_budget:
        work_budget.check()
    return api.get("search/code", {
        "q": query, "per_page": 100, "page": page, "sort": "indexed", "order": "asc",
    })


def rotated_search_bands(maximum_size: int, generated_at: str) -> list[list[int]]:
    starts = [start for start in SEARCH_BAND_STARTS if start <= maximum_size]
    bands = [[low, high - 1] for low, high in zip(starts, starts[1:] + [maximum_size + 1])]
    # A stride of 7 puts consecutive days far apart and still visits every band.
    offset = parse_timestamp(generated_at, "generated_at").toordinal() * 7 % len(bands)
    return bands[offset:] + bands[:offset]


def discover_search_items(api: GitHubAPI, base_query: str, maximum_size: int,
                          progress: ProgressReporter | None = None,
                          checkpoint: DiscoveryCheckpoint | None = None,
                          work_budget: WorkBudget | None = None, *,
                          partial: bool = False, skip_unanswered: bool = False) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    report = progress or (lambda *args, **kwargs: None)
    queue = [(0, maximum_size)]
    if checkpoint and partial:
        queue = [tuple(band) for band in rotated_search_bands(maximum_size, checkpoint.generated_at)]
    partitions: list[dict[str, Any]] = []
    items: dict[tuple[str, str], dict[str, Any]] = {}
    stage = None
    if checkpoint:
        stage = checkpoint.payload["stages"].setdefault(base_query, {
            "queue": [list(interval) for interval in queue], "partitions": [], "items": [], "diagnostics": [],
        })
        queue = [tuple(interval) for interval in stage["queue"]]
        partitions = list(stage["partitions"])
        items = {(item["repository"].casefold(), item["manifest_path"].casefold()): item for item in stage["items"]}

    # Intervals GitHub could not answer stay recorded as unsearched, so a
    # daily discover never fails on one of them and a resume retries them.
    unanswered: list[tuple[int, int]] = []

    def save_progress():
        if stage is not None:
            stage.update({"queue": [list(interval) for interval in unanswered + queue], "partitions": partitions,
                          "items": [items[key] for key in sorted(items)]})
            checkpoint.save_acquisition()

    while queue:
        if partial and checkpoint and checkpoint.search_closed():
            report("search_stopped", pending=len(queue), completed=len(partitions), candidates=len(items))
            break
        if work_budget:
            work_budget.check()
        minimum, maximum = queue[0]
        report("partition_start", size_min=minimum, size_max=maximum, pending=len(queue),
               completed=len(partitions))
        query = partition_query(base_query, minimum, maximum)
        first = search_code_page(api, query, 1, work_budget)
        total = first.get("total_count")
        require(type(total) is int and total >= 0, "GitHub code search returned an invalid total_count")
        if first.get("incomplete_results") is not False:
            require(partial or skip_unanswered, f"GitHub code search is incomplete for {query!r}")
            unanswered.append(queue.pop(0))
            save_progress()
            report("partition_skipped", size_min=minimum, size_max=maximum, pending=len(queue))
            continue
        first_items = first.get("items")
        require(isinstance(first_items, list), "GitHub code search items must be an array")
        if total > SEARCH_PARTITION_MAX or len(first_items) >= 100:
            require(minimum < maximum, f"exact-size search partition {query!r} still exceeds {SEARCH_PARTITION_MAX} results")
            midpoint = (minimum + maximum) // 2
            queue[0:1] = [(minimum, midpoint), (midpoint + 1, maximum)]
            save_progress()
            report("partition_split", size_min=minimum, size_max=maximum, total_count=total,
                   pending=len(queue))
            continue
        stable_items: list[dict[str, Any]] | None = None
        stable_total = 0
        previous_identities: set[tuple[str, str]] | None = None
        instability = "not observed"
        for stability_attempt in range(SEARCH_STABILITY_ATTEMPTS):
            if stability_attempt:
                first = search_code_page(api, query, 1, work_budget)
                total = first.get("total_count")
                first_items = first.get("items")
                require(type(total) is int and 0 <= total <= SEARCH_PARTITION_MAX and isinstance(first_items, list) and len(first_items) < 100,
                        f"search partition {query!r} changed beyond its deterministic boundary")
            responses = [first]
            observed = 0
            raw_identities: set[tuple[str, str]] = set()
            exact_items: list[dict[str, Any]] = []
            stable = True
            for response in responses:
                if response.get("incomplete_results") is not False or response.get("total_count") != total:
                    stable = False
                    break
                page_items = response.get("items")
                require(isinstance(page_items, list), "GitHub code search items must be an array")
                observed += len(page_items)
                for item in page_items:
                    require(isinstance(item, dict), "GitHub code search item must be an object")
                    repository = item.get("repository")
                    path = item.get("path")
                    require(isinstance(repository, dict) and isinstance(repository.get("full_name"), str), "search result repository is invalid")
                    require(isinstance(path, str), "search result path is invalid")
                    identity = (repository["full_name"].casefold(), path.casefold())
                    raw_identities.add(identity)
                    # GitHub filename search is relevance-ranked and can return
                    # near-matches. Only the exact portable manifest basename is
                    # a candidate; one fuzzy hit must not invalidate a complete scan.
                    if PurePosixPath(path).name == "plugin.json":
                        exact_items.append({"repository": repository["full_name"], "manifest_path": path})
            unique_response = stable and len(raw_identities) == observed
            if unique_response and (observed == total or raw_identities == previous_identities):
                stable_items = exact_items
                stable_total = observed
                break
            previous_identities = raw_identities if unique_response else None
            instability = (
                f"total={total}, observed={observed}, unique={len(raw_identities)}, "
                f"page_totals={[response.get('total_count') for response in responses]}"
            )
            if stability_attempt + 1 < SEARCH_STABILITY_ATTEMPTS:
                if work_budget:
                    work_budget.wait(stability_attempt + 1, time.sleep)
                else:
                    time.sleep(stability_attempt + 1)
        if stable_items is None:
            require(partial or skip_unanswered,
                    f"search partition {query!r} changed while pages were acquired ({instability})")
            unanswered.append(queue.pop(0))
            save_progress()
            report("partition_skipped", size_min=minimum, size_max=maximum, pending=len(queue))
            continue
        partitions.append({"query": query, "size_min": minimum, "size_max": maximum, "total_count": stable_total})
        for item in stable_items:
            key = (item["repository"].casefold(), item["manifest_path"].casefold())
            items[key] = item
        queue.pop(0)
        save_progress()
        report("partition_end", size_min=minimum, size_max=maximum, total_count=stable_total,
               completed=len(partitions), pending=len(queue), candidates=len(items))
    partitions.sort(key=lambda item: (item["size_min"], item["size_max"]))
    return [items[key] for key in sorted(items)], list(partitions)


def repository_states(api: GitHubAPI, repositories: list[str],
                      progress: ProgressReporter | None = None,
                      work_budget: WorkBudget | None = None, *,
                      on_batch: Callable[[dict[str, dict[str, Any]]], None] | None = None) -> dict[str, dict[str, Any]]:
    """Resolve immutable default heads in bounded GraphQL batches.

    A per-repository REST metadata + commit flow exceeds the 1,000 requests/hour
    Actions token limit once Discovery reaches the measured 2,300 candidates.
    GraphQL aliases retain the same repository/default-head trust boundary while
    reducing that phase to one request per 50 repositories.
    """
    report = progress or (lambda *args, **kwargs: None)
    original_by_identity: dict[str, str] = {}
    for repository in repositories:
        original_by_identity.setdefault(repository.casefold(), repository)
    identities = sorted(original_by_identity)
    states: dict[str, dict[str, Any]] = {}
    for offset in range(0, len(identities), REPOSITORY_GRAPHQL_BATCH):
        if work_budget:
            work_budget.check()
        batch = identities[offset:offset + REPOSITORY_GRAPHQL_BATCH]
        report("graphql_batch_start", offset=offset, count=len(batch), total=len(identities))
        declarations: list[str] = []
        selections: list[str] = []
        variables: dict[str, object] = {}
        for index, repository_identity in enumerate(batch):
            repository = original_by_identity[repository_identity]
            require(REPOSITORY_RE.fullmatch(repository) is not None, f"invalid repository {repository!r}")
            owner, name = repository.split("/", 1)
            declarations.extend((f"$owner{index}: String!", f"$name{index}: String!"))
            variables[f"owner{index}"], variables[f"name{index}"] = owner, name
            selections.append(
                f"r{index}: repository(owner: $owner{index}, name: $name{index}) {{ "
                "nameWithOwner isPrivate isArchived stargazerCount pushedAt updatedAt "
                "defaultBranchRef { target { ... on Commit { oid } } } }"
            )
        query = "query(" + ", ".join(declarations) + ") { " + " ".join(selections) + " }"
        data = api.graphql(query, variables)
        require(set(data) == {f"r{index}" for index in range(len(batch))}, "GitHub GraphQL repository batch is incomplete")
        batch_states = {}
        for index, repository_identity in enumerate(batch):
            repository = original_by_identity[repository_identity]
            metadata = data[f"r{index}"]
            if metadata is None:
                batch_states[repository] = {"repository": repository, "available": False}
                continue
            require(isinstance(metadata, dict), f"{repository}: repository metadata is invalid")
            if metadata.get("isPrivate") is not False or metadata.get("isArchived") is True:
                batch_states[repository] = {"repository": repository, "available": False}
                continue
            full_name = metadata.get("nameWithOwner")
            default_ref = metadata.get("defaultBranchRef")
            target = default_ref.get("target") if isinstance(default_ref, dict) else None
            revision = target.get("oid") if isinstance(target, dict) else None
            require(isinstance(full_name, str) and REPOSITORY_RE.fullmatch(full_name) is not None,
                    f"{repository}: canonical repository identity is invalid")
            if not isinstance(revision, str) or SHA_RE.fullmatch(revision) is None:
                # An empty repository has no head, and a SHA-256 repository has
                # one the catalog cannot pin. Neither may fail the whole run.
                batch_states[repository] = {"repository": repository, "available": False}
                continue
            updated = metadata.get("pushedAt") or metadata.get("updatedAt")
            parse_timestamp(updated, f"{repository}.updated_at")
            stars = metadata.get("stargazerCount")
            require(type(stars) is int and stars >= 0, f"{repository}: invalid star count")
            batch_states[repository] = {
                "repository": full_name.casefold(), "revision": revision, "stars": stars,
                "updated_at": updated, "available": True,
            }
        # The coordinator commits each fully checked batch before another API
        # request can yield. Workers never own repository-state persistence.
        if on_batch:
            on_batch(batch_states)
        states.update(batch_states)
        report("graphql_batch_end", completed=offset + len(batch), total=len(identities))
    return states


def bounded_package_files(repository: PinnedRepository, package_path: str, *,
                          max_files: int = MAX_FILES, max_file_bytes: int = MAX_FILE_BYTES,
                          max_tree_bytes: int = MAX_TREE_BYTES) -> list[tuple[str, int, bytes]]:
    budget = getattr(repository, "work_budget", None)
    git_options = {"work_budget": budget} if budget else {}
    prefix = normalized_path(package_path)
    pathspec = prefix or "."
    raw = git(repository.root, "ls-tree", "-rz", "-r", repository.revision, "--", pathspec, **git_options)
    records: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    prefix_with_slash = prefix + "/" if prefix else ""
    for row in raw.split(b"\0"):
        if budget:
            budget.check()
        if not row:
            continue
        try:
            metadata, encoded_path = row.split(b"\t", 1)
            mode, kind, object_id = metadata.decode("ascii").split(" ")
            full_path = encoded_path.decode("utf-8")
        except (ValueError, UnicodeError) as error:
            raise DiscoveryError("package tree contains an invalid Git entry") from error
        require(kind == "blob" and mode in GIT_MODES, f"unsupported package tree entry: {full_path}")
        try:
            portable_path(full_path, "package tree")
        except BridgeError as error:
            # A hostile or non-portable Git pathname invalidates only this
            # package. It is deterministic package data, not an acquisition
            # failure that should block replacement of the whole LKG index.
            raise DiscoveryError(str(error)) from error
        folded = full_path.casefold()
        require(folded not in seen, f"package tree contains a case-colliding path: {full_path}")
        seen.add(folded)
        require(not prefix_with_slash or full_path.startswith(prefix_with_slash), f"package tree escaped {prefix!r}")
        relative = full_path[len(prefix_with_slash):]
        require(relative and relative != full_path or not prefix, "package tree path normalization failed")
        records.append((full_path, mode, object_id))
        if len(records) > max_files:
            raise DiscoveryInputLimitError(f"package tree exceeds {max_files} files")
    require(bool(records), f"package path {pathspec!r} is empty")
    # Imported late: skillspector_acquisition imports this module. Batched reads
    # keep large packages inside a slice, and size and pack limits are enforced
    # while the blobs are still being transferred.
    from scripts.skillspector_acquisition import read_blobs
    try:
        blobs = read_blobs(repository, [object_id for _, _, object_id in records], max_files=max_files,
                           max_file_bytes=max_file_bytes, max_tree_bytes=max_tree_bytes,
                           budget=budget or WorkBudget(1800))
    except CheckpointYield as error:
        # Only an expired slice may yield. A single stalled Git command is this
        # package's failure, otherwise every later slice would stall on it again.
        if budget:
            budget.check()
        raise BridgeError("package acquisition timed out") from error
    result: list[tuple[str, int, bytes]] = []
    for full_path, mode, object_id in records:
        body = blobs[object_id]
        require(not body.startswith(LFS_HEADER), f"Git LFS pointer is forbidden: {full_path}")
        result.append((full_path[len(prefix_with_slash):], GIT_MODES[mode], body))
    return result


def materialize_package(files: list[tuple[str, int, bytes]], root: Path, work_budget=None) -> None:
    for relative, mode, body in files:
        if work_budget:
            work_budget.check()
        try:
            path = portable_path(relative, "package file")
        except BridgeError as error:
            raise DiscoveryError(str(error)) from error
        destination = root.joinpath(*PurePosixPath(path).parts)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(body)
        destination.chmod(mode)


def validate_document(document: object, schema_path: Path, label: str) -> None:
    schema = read_json(schema_path)
    validator = jsonschema.Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(document), key=lambda item: list(item.absolute_path))
    if errors:
        error = errors[0]
        location = "/".join(str(part) for part in error.absolute_path) or "<root>"
        raise DiscoveryError(f"{label}: schema error at {location}: {error.message}")


def package_facts(root: Path) -> dict[str, Any]:
    manifest_path = root / "plugin.json"
    require(manifest_path.is_file(), "plugin.json is missing")
    manifest = read_json(manifest_path)
    validate_document(manifest, PLUGIN_SCHEMA, "plugin.json")
    mcp_count = 0
    transports: set[str] = set()
    mcp_path = root / "mcp.json"
    if mcp_path.is_file():
        mcp = read_json(mcp_path)
        validate_document(mcp, MCP_SCHEMA, "mcp.json")
        servers = mcp["mcpServers"]
        mcp_count = len(servers)
        transports = {server["type"] for server in servers.values()}
    skills = [path for path in root.glob("skills/*/SKILL.md") if path.is_file() and not path.is_symlink()]
    extensions = manifest.get("extensions") or {}
    component_counts = {"extensions": len(extensions), "mcp": mcp_count, "skills": len(skills)}
    portable = mcp_count > 0 or len(skills) > 0
    author = manifest.get("author")
    if isinstance(author, dict):
        author = {key: str(author[key])[:2048] for key in ("name", "email", "url") if key in author}
        if "name" not in author:
            author = None
    else:
        author = None
    return {
        "name": manifest["name"],
        "version": manifest.get("version"),
        "description": str(manifest.get("description") or "")[:500],
        "author": author,
        "license": manifest.get("license"),
        "components": component_counts,
        "mcp_transports": sorted(transports),
        "compatible_clients": PORTABLE_CLIENTS if portable else [],
        "authentication": "unknown" if mcp_count else "not_required",
        "manifest_digest": digest_bytes(manifest_path.read_bytes()),
        "tree_digest": directory_tree_digest(root),
    }


def reviewed_release_map(path: Path) -> dict[tuple[str, str, str], str]:
    source = read_json(path)
    result: dict[tuple[str, str, str], str] = {}
    for distribution in source.get("distributions", []):
        for release in distribution.get("releases", []):
            package_source = release.get("package_source", {})
            repository = str(package_source.get("repository", "")).casefold()
            revision = str(package_source.get("revision", ""))
            package_path = normalized_path(str(package_source.get("path", "")))
            if repository and SHA_RE.fullmatch(revision):
                result[(repository, revision, package_path.casefold())] = distribution["id"]
    return result


def make_record(repository: PinnedRepository, state: dict[str, Any], package_path: str, generated_at: str,
                previous: dict[str, Any] | None, reviewed: dict[tuple[str, str, str], str]) -> dict[str, Any]:
    budget = getattr(repository, "work_budget", None)
    files = bounded_package_files(repository, package_path)
    with tempfile.TemporaryDirectory(prefix="uap-discovery-package-") as temporary:
        root = Path(temporary)
        materialize_package(files, root, budget)
        if budget:
            budget.check()
        facts = package_facts(root)
        if budget:
            budget.check()
    canonical_repository = state["repository"]
    identity = (canonical_repository, state["revision"], package_path.casefold())
    return {
        "slug": discovery_slug(canonical_repository, package_path),
        "name": facts["name"],
        "description": facts["description"],
        "owner": canonical_repository.split("/", 1)[0],
        "repository": canonical_repository,
        "package_path": package_path,
        "revision": state["revision"],
        "version": facts["version"],
        "license": facts["license"],
        "schema_version": "1.0.0",
        "components": facts["components"],
        "mcp_transports": facts["mcp_transports"],
        "compatible_clients": facts["compatible_clients"],
        "authentication": facts["authentication"],
        "status": "conformant_unreviewed",
        "runtime_reviewed": False,
        "tree_digest": facts["tree_digest"],
        "manifest_digest": facts["manifest_digest"],
        "stars": state["stars"],
        "repository_updated_at": state["updated_at"],
        "reviewed_distribution_id": reviewed.get(identity),
        "availability": "available",
        "author": facts["author"],
        "first_seen": previous["first_seen"] if previous else generated_at,
        "last_seen": generated_at,
    }


def load_previous(path: Path | None) -> list[dict[str, Any]]:
    if path is None:
        return []
    try:
        value = read_bounded_json(path, max_bytes=MAX_PREVIOUS_SNAPSHOT_BYTES)
        validate_with_schema(value, SNAPSHOT_SCHEMA)
    except PublicationError as error:
        raise DiscoveryError(str(error)) from error
    require(value.get("complete") is True, "previous Discovery snapshot is incomplete")
    validate_previous_records(value["records"])
    return value["records"]


def validate_previous_records(records: list[dict[str, Any]]) -> None:
    identities: set[str] = set()
    slugs: set[str] = set()
    for record in records:
        identity = record_identity(record["repository"], record["package_path"])
        require(identity not in identities, f"previous Discovery snapshot has duplicate package identity {identity!r}")
        require(record["slug"] not in slugs, f"previous Discovery snapshot has duplicate slug {record['slug']!r}")
        require(record["slug"] == discovery_slug(record["repository"], record["package_path"]),
                f"previous Discovery snapshot has a non-canonical slug {record['slug']!r}")
        identities.add(identity)
        slugs.add(record["slug"])


def deduplicate_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse byte-identical scan duplicates without hiding conflicts.

    GitHub search can return the same manifest through overlapping partitions
    or seed queries. The signed feed has one identity per repository/path, so
    an exact duplicate is harmless while two different records for that
    identity must remain a publication error.
    """
    unique: dict[str, dict[str, Any]] = {}
    for record in records:
        identity = record_identity(record["repository"], record["package_path"])
        prior = unique.get(identity)
        if prior is None:
            unique[identity] = record
            continue
        require(prior == record, f"conflicting duplicate package identity {identity!r}")
    return list(unique.values())


def candidate_paths(items: list[dict[str, Any]]) -> tuple[dict[str, set[str]], list[dict[str, str]]]:
    result: dict[str, set[str]] = {}
    diagnostics: list[dict[str, str]] = []
    canonical_keys: dict[str, str] = {}
    for item in items:
        repository = item["repository"]
        manifest_path = item["manifest_path"]
        if REPOSITORY_RE.fullmatch(repository) is None:
            diagnostics.append({
                "kind": "unsupported_source", "repository": repository,
                "path": manifest_path,
                "error": "repository identity is outside the supported Discovery format",
            })
            continue
        try:
            # Validate the original hit before pathlib can normalize unsafe paths.
            manifest = portable_path(manifest_path, "manifest path")
        except BridgeError as error:
            diagnostics.append({
                "kind": "unsupported_source", "repository": repository,
                "path": manifest_path, "error": str(error),
            })
            continue
        if manifest.name != "plugin.json":
            diagnostics.append({
                "kind": "unsupported_source", "repository": repository,
                "path": manifest_path, "error": f"invalid manifest path {manifest_path}",
            })
            continue
        package_path = "" if str(manifest.parent) == "." else normalized_path(str(manifest.parent))
        if DISCOVERY_PACKAGE_PATH_RE.fullmatch(package_path) is None:
            diagnostics.append({
                "kind": "unsupported_source", "repository": repository,
                "path": manifest_path, "error": "package path is outside the Discovery schema",
            })
            continue
        key = canonical_keys.setdefault(repository.casefold(), repository)
        result.setdefault(key, set()).add(package_path)
    return result, diagnostics


def retained_paths(previous_records: list[dict[str, Any]], found: dict[str, set[str]]) -> dict[str, set[str]]:
    """Published and found paths, one repository key and one path per record identity.

    A spelling that only search reports replaces the published one, so a
    case-only rename never yields two packages with the same identity.
    """
    names: dict[str, str] = {}
    spelled: dict[str, tuple[str, str]] = {}
    for record in previous_records:
        name = names.setdefault(record["repository"].casefold(), record["repository"])
        spelled[record_identity(name, record["package_path"])] = (name, record["package_path"])
    variants: dict[str, tuple[str, set[str]]] = {}
    for repository, package_paths in found.items():
        name = names.setdefault(repository.casefold(), repository)
        for path in package_paths:
            variants.setdefault(record_identity(name, path), (name, set()))[1].add(path)
    for identity, (name, spellings) in variants.items():
        if identity not in spelled or spelled[identity][1] not in spellings:
            spelled[identity] = (name, min(spellings))
    paths: dict[str, set[str]] = {}
    for name, path in spelled.values():
        paths.setdefault(name, set()).add(path)
    return paths


def scan_repository(repository_name: str, state: dict[str, Any],
                    pending: list[tuple[str, str, dict[str, Any] | None]], generated_at: str,
                    reviewed: dict[tuple[str, str, str], str], mirror_root: Path | None,
                    github_token: str | None = None,
                    work_budget: WorkBudget | None = None,
                    ) -> tuple[dict[str, dict[str, Any]], list[dict[str, str]]]:
    """Materialize one pinned repository once and validate all of its packages."""
    records: dict[str, dict[str, Any]] = {}
    diagnostics: list[dict[str, str]] = []
    try:
        pinned = PinnedRepository(
            state["repository"], state["revision"], mirror_root,
            github_token=github_token if mirror_root is None else None,
            **({"work_budget": work_budget} if work_budget else {}),
        )
    except BridgeError as error:
        diagnostics.append({
            "kind": "scan_error", "repository": repository_name, "path": "", "error": str(error),
        })
        return records, diagnostics
    try:
        for package_path, identity, prior in pending:
            if work_budget:
                work_budget.check()
            try:
                records[identity] = make_record(pinned, state, package_path, generated_at, prior, reviewed)
            except BridgeError as error:
                diagnostics.append({
                    "kind": "scan_error", "repository": state["repository"],
                    "path": package_path, "error": str(error),
                })
            except CheckpointYield:
                raise
            except Exception as error:
                diagnostics.append({
                    "kind": "invalid", "repository": state["repository"],
                    "path": package_path, "error": str(error),
                })
                if prior:
                    records[identity] = {**prior, "availability": "unavailable"}
    except CheckpointYield as error:
        # Only the coordinator writes checkpoints. An interrupted package has
        # no outcome; earlier valid/invalid packages can survive the slice.
        raise PackageCheckpointYield(error, records, [item for item in diagnostics if item["kind"] == "invalid"]) from error
    finally:
        pinned.close()
    return records, diagnostics


def acquire_candidate(*, api, config, mode, previous_records, progress=None, checkpoint=None, work_budget=None):
    effective_mode = "discover" if mode == "refresh" and not previous_records else mode
    report = progress or (lambda *args, **kwargs: None)
    partitions: list[dict[str, Any]] = []
    diagnostics: list[dict[str, str]] = []
    if effective_mode == "refresh":
        paths = retained_paths(previous_records, {})
    else:
        report("phase_start", phase="global_search")
        items, partitions = discover_search_items(api, config["query"], config["maximum_file_size"], progress,
                                                  checkpoint, work_budget, partial=effective_mode == "discover")
        report("phase_end", phase="global_search", candidates=len(items), partitions=len(partitions))
        by_identity = {(item["repository"].casefold(), item["manifest_path"].casefold()): item for item in items}
        for seed in config["seeds"]:
            seed_query = config["query"] + " repo:" + seed["repository"]
            for prefix in seed["paths"] or [""]:
                scoped_query = seed_query + (" path:" + prefix if prefix else "")
                report("phase_start", phase="seed_search", repository=seed["repository"])
                seed_items, seed_partitions = discover_search_items(
                    api, scoped_query, config["maximum_file_size"], progress, checkpoint, work_budget,
                    skip_unanswered=effective_mode == "discover")
                report("phase_end", phase="seed_search", repository=seed["repository"],
                       candidates=len(seed_items), partitions=len(seed_partitions))
                partitions.extend(seed_partitions)
                for item in seed_items:
                    by_identity[(item["repository"].casefold(), item["manifest_path"].casefold())] = item
        items = [by_identity[key] for key in sorted(by_identity)]
        partitions.sort(key=lambda item: (item["query"], item["size_min"], item["size_max"]))
        paths, diagnostics = candidate_paths(items)
        # A partial discover search rechecks everything already published, so
        # nothing depends on being found again. Reconcile trusts search only.
        paths = retained_paths(previous_records if effective_mode == "discover" else [], paths)
    if checkpoint:
        for stage in checkpoint.payload["stages"].values():
            diagnostics.extend(stage["diagnostics"])
        checkpoint.payload["refresh_paths"] = {repository: sorted(package_paths) for repository, package_paths in paths.items()} if effective_mode == "refresh" else {}
        checkpoint.payload["complete"] = True
        checkpoint.save_acquisition()
    return paths, partitions, diagnostics


def validate_repository_outcomes(state, pending, records, result_diagnostics, generated_at, *, complete=None):
    """Bind reusable outcomes to the full immutable inputs, not a resume subset."""
    allowed = {identity: prior for _, identity, prior in pending}
    package_paths = {identity: path for path, identity, _ in pending}
    pending_paths = {path: identity for path, identity, _ in pending}
    invalid = set()
    for diagnostic in result_diagnostics:
        require(diagnostic["kind"] == "invalid" and diagnostic["repository"] == state["repository"]
                and diagnostic["path"] in pending_paths, "checkpoint diagnostic is outside immutable package inputs")
        identity = pending_paths[diagnostic["path"]]
        require(identity not in invalid, "checkpoint has duplicate package diagnostics")
        invalid.add(identity)
    for identity, record in records.items():
        require(identity in allowed, "checkpoint result is outside immutable package inputs")
        if record["availability"] == "available":
            require(identity not in invalid, "checkpoint has conflicting package outcomes")
            require(record["repository"] == state["repository"] and record["revision"] == state["revision"]
                    and record_identity(record["repository"], record["package_path"]) == identity
                    and record["package_path"] == package_paths[identity]
                    and record["slug"] == discovery_slug(state["repository"], package_paths[identity])
                    and record["last_seen"] == generated_at, "checkpoint result source is invalid")
        else:
            require(identity in invalid, "checkpoint unavailable result has no invalid outcome")
            require(allowed[identity] is not None and record == {**allowed[identity], "availability": "unavailable"},
                    "checkpoint unavailable result differs from previous input")
    for identity in invalid:
        require(allowed[identity] is None or identity in records,
                "checkpoint invalid outcome is missing unavailable previous record")
    accounted = set(records) | invalid
    require(accounted.issubset(allowed), "checkpoint result is outside immutable package inputs")
    if complete is True:
        require(accounted == set(allowed), "checkpoint result is missing package outcomes")
    elif complete is False:
        require(accounted != set(allowed), "partial checkpoint has no unfinished packages")
    return accounted


def build_candidate(*, api: GitHubAPI, config: dict[str, Any], mode: str, generated_at: str,
                    previous_records: list[dict[str, Any]], mirror_root: Path | None = None,
                    repository_workers: int = DEFAULT_REPOSITORY_WORKERS,
                    progress: ProgressReporter | None = None,
                    checkpoint: DiscoveryCheckpoint | None = None, validation_only: bool = False,
                    work_budget: WorkBudget | None = None,
                    ) -> tuple[dict[str, Any], list[dict[str, str]]]:
    parse_timestamp(generated_at, "generated_at")
    require(type(repository_workers) is int and 1 <= repository_workers <= MAX_REPOSITORY_WORKERS,
            f"repository workers must be between 1 and {MAX_REPOSITORY_WORKERS}")
    validate_previous_records(previous_records)
    effective_mode = "discover" if mode == "refresh" and not previous_records else mode
    report = progress or (lambda *args, **kwargs: None)
    report("phase_start", phase="candidate", mode=effective_mode, requested_mode=mode,
           previous_records=len(previous_records))
    previous = {record_identity(item["repository"], item["package_path"]): item for item in previous_records}
    if validation_only:
        require(checkpoint is not None and checkpoint.payload["complete"], "validation requires a complete acquisition checkpoint")
    paths, partitions, diagnostics = acquire_candidate(api=api, config=config, mode=mode,
        previous_records=previous_records, progress=progress, checkpoint=checkpoint, work_budget=work_budget)
    records: dict[str, dict[str, Any]] = dict(previous)
    reviewed = reviewed_release_map(DIRECTORY_SOURCE)
    if checkpoint:
        checkpoint.start_validation({"previous": previous_records, "reviewed": sorted([list(key), value] for key, value in reviewed.items()),
            "source_context": {"github_sha": os.environ.get("GITHUB_SHA"), "mirror_root": str(mirror_root.resolve()) if mirror_root else None}},
            lambda cached_records: validate_document({"search_schema_version": 1, "sequence": 1,
                "generated_at": generated_at, "records": cached_records}, SEARCH_SCHEMA, "checkpoint records"), list(paths))
    discovered = {record_identity(repository, path) for repository, package_paths in paths.items() for path in package_paths}
    report("phase_start", phase="repository_states", repositories=len(paths))
    states = dict(checkpoint.states) if checkpoint else {}
    missing_states = [name for name in paths if name not in states]
    if missing_states:
        resolved = repository_states(api, missing_states, progress, **({"work_budget": work_budget} if work_budget else {}),
                                     **({"on_batch": checkpoint.save_states} if checkpoint else {}))
        # Also commit resolver returns from injected implementations that do not
        # use the per-batch callback. No validation starts before this succeeds.
        if checkpoint:
            unsaved = {name: state for name, state in resolved.items() if name not in checkpoint.states}
            if unsaved:
                checkpoint.save_states(unsaved)
            states = dict(checkpoint.states)
        else:
            states.update(resolved)
    require(set(states) == set(paths), "repository states are incomplete")
    report("phase_end", phase="repository_states", repositories=len(states))
    repository_jobs: dict[str, tuple[dict[str, Any], list[tuple[str, str, dict[str, Any] | None]]]] = {}
    for repository_name in sorted(paths):
        state = states[repository_name]
        if not state["available"]:
            for package_path in paths[repository_name]:
                identity = record_identity(repository_name, package_path)
                if identity in records:
                    records[identity] = {**records[identity], "availability": "unavailable"}
            diagnostics.append({"kind": "unavailable", "repository": repository_name, "path": "", "error": "repository is archived, not public or has no pinnable default commit"})
            continue
        canonical_repository = state["repository"]
        transferred = canonical_repository != repository_name.casefold()
        for package_path in paths[repository_name]:
            discovered.add(record_identity(canonical_repository, package_path))
        if transferred:
            for package_path in paths[repository_name]:
                old_identity = record_identity(repository_name, package_path)
                if old_identity in records:
                    records[old_identity] = {**records[old_identity], "availability": "unavailable"}
        pending: list[tuple[str, str, dict[str, Any] | None]] = []
        for package_path in sorted(paths[repository_name]):
            identity = record_identity(canonical_repository, package_path)
            prior = previous.get(identity)
            if prior is None and transferred:
                prior = previous.get(record_identity(repository_name, package_path))
            # Repository metadata comes from the immutable default-head lookup.
            # If that identity did not change, no package bytes need to be fetched
            # or parsed again. A transfer is deliberately excluded: its canonical
            # repository and install slug must be rebuilt even when the commit SHA
            # happens to remain identical.
            if not transferred and prior and prior["revision"] == state["revision"] and prior.get("availability") == "available":
                retained = dict(prior)
                retained.update({"stars": state["stars"], "repository_updated_at": state["updated_at"], "last_seen": generated_at})
                records[identity] = retained
                continue
            pending.append((package_path, identity, prior))
        if not pending:
            continue
        repository_jobs[repository_name] = (state, pending)
    completed: dict[str, tuple[dict[str, dict[str, Any]], list[dict[str, str]]]] = {}
    # Retain the complete input set for digests, merge validation and ordering.
    # Filtering already-completed packages must never narrow source bindings.
    full_jobs = dict(repository_jobs)
    job_digests = {name: sha256_digest(canonical_json({"source": state,
                                                   "pending": [list(item) for item in pending]}))
                   for name, (state, pending) in repository_jobs.items()} if checkpoint else {}
    if checkpoint:
        require(set(checkpoint.results).issubset(repository_jobs), "checkpoint result has no immutable package inputs")
        require(all(result["input_digest"] == job_digests[name] for name, result in checkpoint.results.items()),
                "checkpoint result input digest differs from frozen inputs")
        for name in list(repository_jobs):
            cached = checkpoint.result(name, job_digests[name])
            if cached is not None:
                state, pending = repository_jobs[name]
                cached_records = dict(cached[0])
                accounted = validate_repository_outcomes(state, pending, cached_records, cached[1], generated_at,
                                                          complete=cached[2])
                for identity, record in cached_records.items():
                    if record["availability"] == "available":
                        cached_records[identity] = {**record, "stars": state["stars"], "repository_updated_at": state["updated_at"]}
                completed[name] = (cached_records, cached[1])
                if cached[2]:
                    del repository_jobs[name]
                else:
                    repository_jobs[name] = (state, [item for item in pending if item[1] not in accounted])
                report("repository_resumed", repository=name, records=len(cached[0]))

    def run_repository(repository_name, state, pending):  # noqa: ANN001
        if work_budget:
            work_budget.check()
        report("repository_start", repository=repository_name, packages=len(pending))
        try:
            result = scan_repository(repository_name, state, pending, generated_at, reviewed, mirror_root,
                                     getattr(api, "token", None), *([work_budget] if work_budget else []))
        except CheckpointYield:
            raise
        except Exception as error:
            report("repository_end", repository=repository_name, result="failed", error_type=type(error).__name__)
            raise
        report("repository_end", repository=repository_name, records=len(result[0]), diagnostics=len(result[1]))
        return result

    report("phase_start", phase="repository_validation", repositories=len(repository_jobs))
    if repository_jobs:
        worker_count = min(repository_workers, len(repository_jobs))
        with ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="discovery-repository") as executor:
            jobs = iter(repository_jobs.items())
            futures = {}

            def submit_next():
                job = next(jobs, None)
                if job is None:
                    return
                if work_budget:
                    work_budget.check()
                name, (state, pending) = job
                futures[executor.submit(run_repository, name, state, pending)] = name

            def collect(future, repository_name):
                package_yield = None
                try:
                    repository_records, repository_diagnostics = future.result()
                except PackageCheckpointYield as error:
                    repository_records, repository_diagnostics = error.records, error.diagnostics
                    package_yield = error
                except CheckpointYield:
                    raise
                except Exception as error:
                    repository_records, repository_diagnostics = {}, [{
                        "kind": "scan_error", "repository": repository_name, "path": "",
                        "error": f"repository scan failed: {error}"[:MAX_DIAGNOSTIC_ERROR_CHARS],
                    }]
                state, pending = full_jobs[repository_name]
                prior_records, prior_diagnostics = completed.get(repository_name, ({}, []))
                require(not set(prior_records).intersection(repository_records), "duplicate resumed package records")
                merged_records = {**prior_records, **repository_records}
                # Schema errors can echo large untrusted values. Clamp before
                # persisting so resumed and uninterrupted diagnostics agree.
                merged_diagnostics = prior_diagnostics + [
                    {**diagnostic, "error": diagnostic["error"][:MAX_DIAGNOSTIC_ERROR_CHARS]}
                    for diagnostic in repository_diagnostics
                ]
                order = {path: offset for offset, (path, _, _) in enumerate(pending)}
                merged_diagnostics.sort(key=lambda diagnostic: order.get(diagnostic["path"], -1))
                completed[repository_name] = (merged_records, merged_diagnostics)
                # A transient source error cannot become a reusable package
                # outcome, even if a worker returned a record for that path.
                error_paths = {item["path"] for item in merged_diagnostics if item["kind"] == "scan_error"}
                error_identities = {identity for path, identity, _ in pending if path in error_paths}
                safe_records = {**prior_records, **{identity: record for identity, record in repository_records.items()
                                                   if identity not in error_identities}}
                safe_diagnostics = prior_diagnostics + [
                    {**item, "error": item["error"][:MAX_DIAGNOSTIC_ERROR_CHARS]}
                    for item in repository_diagnostics if item["kind"] == "invalid" and item["path"] not in error_paths
                ]
                safe_diagnostics.sort(key=lambda diagnostic: order[diagnostic["path"]])
                accounted = validate_repository_outcomes(state, pending, safe_records, safe_diagnostics, generated_at)
                all_accounted = accounted == {identity for _, identity, _ in pending}
                result_complete = all_accounted and not error_paths
                require(package_yield is None or not result_complete, "package yield contains a complete repository")
                require(package_yield is not None or error_paths or all_accounted,
                        "repository result is missing package outcomes")
                require(not all_accounted or result_complete, "failed repository has no unfinished packages")
                if checkpoint and accounted:
                    checkpoint.save_result(repository_name, job_digests[repository_name],
                        [[identity, record] for identity, record in sorted(safe_records.items())], safe_diagnostics, result_complete)
                if package_yield:
                    raise package_yield

            try:
                for _ in range(worker_count):
                    submit_next()
                while futures:
                    ready, _ = wait(futures, timeout=work_budget.remaining() if work_budget else None,
                                    return_when=FIRST_COMPLETED)
                    if not ready:
                        work_budget.check()
                        continue
                    future = next(iter(ready))
                    repository_name = futures.pop(future)
                    collect(future, repository_name)
                    if work_budget:
                        work_budget.check()
                    submit_next()
            except CheckpointYield:
                # Stop admission, then drain reads bounded by the same slice
                # deadline. Completed package outcomes from interrupted reads
                # remain durable; unfinished/error packages stay retryable.
                for future in futures:
                    future.cancel()
                for future, repository_name in futures.items():
                    if future.cancelled():
                        continue
                    try:
                        collect(future, repository_name)
                    except CheckpointYield:
                        pass
                raise
            except BaseException:
                # A disk/checkpoint failure is fatal. Do not let queued source
                # fetches continue after we can no longer preserve their work.
                for future in futures:
                    future.cancel()
                raise
    report("phase_end", phase="repository_validation", repositories=len(completed))
    # Futures may complete in any order. Merge only by source order so records
    # and diagnostics remain byte-for-byte deterministic.
    skipped_errors = 0
    for repository_name in sorted(completed):
        repository_records, repository_diagnostics = completed[repository_name]
        records.update(repository_records)
        diagnostics.extend(repository_diagnostics)
        # Discover leaves a never published package out when it cannot be read;
        # a later run finds it again. A published one still blocks publication.
        if mode == "discover" and all(identity in repository_records or prior is None
                                      for _, identity, prior in full_jobs[repository_name][1]):
            skipped_errors += sum(item["kind"] == "scan_error" for item in repository_diagnostics)
    if effective_mode == "reconcile":
        for identity, record in list(records.items()):
            if identity in discovered:
                continue
            unavailable = dict(record)
            unavailable["availability"] = "unavailable"
            records[identity] = unavailable
    ordered = sorted(
        deduplicate_records(list(records.values())),
        key=lambda item: (item["repository"], item["package_path"].casefold(), item["slug"]),
    )
    maximum_records = min(config.get("maximum_records", MAX_RECORDS), MAX_RECORDS)
    require(len(ordered) <= maximum_records, f"Discovery Index exceeds {maximum_records} records")
    previous_available = sum(record.get("availability") == "available" for record in previous_records)
    current_available = sum(record.get("availability") == "available" for record in ordered)
    if (
        previous_available >= MIN_AVAILABLE_RECORDS_FOR_DROP_GUARD
        and current_available * 2 < previous_available
    ):
        diagnostics.append({
            "kind": "scan_error",
            "repository": "*",
            "path": "",
            "error": (
                "available Discovery records fell from "
                f"{previous_available} to {current_available}; preserving the last-known-good index"
            ),
        })
    complete = sum(item["kind"] == "scan_error" for item in diagnostics) == skipped_errors
    candidate_path_identities = sorted(
        record_identity(repository, package_path)
        for repository, package_paths in paths.items()
        for package_path in package_paths
    )
    query_manifest = {
        "schema_version": config["schema_version"], "mode": effective_mode, "query": config["query"],
        "partitions": partitions, "candidate_paths_digest": sha256_digest(canonical_json(candidate_path_identities)),
    }
    candidate = {
        "candidate_schema_version": 1,
        "mode": effective_mode,
        "generated_at": generated_at,
        "complete": complete,
        "query_manifest_digest": sha256_digest(canonical_json(query_manifest)),
        "partitions": partitions,
        "records": ordered,
    }
    validate_document({
        "search_schema_version": 1,
        "sequence": 1,
        "generated_at": generated_at,
        "records": ordered,
    }, SEARCH_SCHEMA, "Discovery candidate records")
    report("phase_end", phase="candidate", complete=complete, records=len(ordered), diagnostics=len(diagnostics))
    return candidate, diagnostics


def load_config(path: Path) -> dict[str, Any]:
    value = read_json(path)
    require(set(value) == {"schema_version", "query", "maximum_file_size", "maximum_records", "seeds"}, "Discovery config fields are invalid")
    require(value["schema_version"] == 1, "Discovery config schema version is invalid")
    require(isinstance(value["query"], str) and SCHEMA_URI in value["query"], "Discovery query must bind Agent Plugins 1.0")
    require(type(value["maximum_file_size"]) is int and 1 <= value["maximum_file_size"] <= 1 << 20, "invalid maximum file size")
    require(type(value["maximum_records"]) is int and 1 <= value["maximum_records"] <= MAX_RECORDS, "invalid maximum records")
    require(isinstance(value["seeds"], list), "Discovery seeds must be an array")
    for seed in value["seeds"]:
        require(isinstance(seed, dict) and set(seed) == {"repository", "paths"}, "Discovery seed fields are invalid")
        require(isinstance(seed["repository"], str) and REPOSITORY_RE.fullmatch(seed["repository"]), "Discovery seed repository is invalid")
        require(isinstance(seed["paths"], list), "Discovery seed paths must be an array")
        for path in seed["paths"]:
            require(isinstance(path, str), "Discovery seed path must be a string")
            normalized_path(path)
    return value


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("refresh", "discover", "reconcile"), required=True)
    parser.add_argument("--phase", choices=("acquire", "validate", "all"), default="all")
    parser.add_argument("--checkpoint-dir", type=Path)
    parser.add_argument("--work-budget-seconds", type=float)
    parser.add_argument("--config", type=Path, default=ROOT / "registry" / "discovery" / "config.json")
    parser.add_argument("--previous-snapshot", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--diagnostics-output", type=Path, required=True)
    parser.add_argument("--generated-at")
    parser.add_argument("--mirror-root", type=Path)
    parser.add_argument("--repository-workers", type=int, default=DEFAULT_REPOSITORY_WORKERS)
    args = parser.parse_args()
    progress = ProgressReporter()
    checkpoint = None
    try:
        require(args.phase == "all" or args.checkpoint_dir is not None, "--checkpoint-dir is required for split phases")
        require(args.work_budget_seconds is None or (args.checkpoint_dir is not None and args.phase != "all"),
                "--work-budget-seconds requires a split phase and --checkpoint-dir")
        work_budget = WorkBudget(args.work_budget_seconds) if args.work_budget_seconds is not None else None
        config = load_config(args.config)
        previous = load_previous(args.previous_snapshot)
        checkpoint = DiscoveryCheckpoint(args.checkpoint_dir, root=ROOT, config=config, mode=args.mode,
            generated_at=args.generated_at, previous_records=previous) if args.checkpoint_dir else None
        generated_at = checkpoint.generated_at if checkpoint else args.generated_at or format_timestamp(datetime.now(timezone.utc))
        if args.phase == "validate":
            require(checkpoint.path.exists() and checkpoint.payload["complete"], "complete acquisition checkpoint is required")
        api = GitHubAPI(os.environ.get("GITHUB_TOKEN", ""), progress=progress, work_budget=work_budget)
        if args.phase == "acquire":
            _, _, diagnostics = acquire_candidate(api=api, config=config, mode=args.mode,
                previous_records=previous, progress=progress, checkpoint=checkpoint, work_budget=work_budget)
            checkpoint.now = datetime.now(timezone.utc)
            checkpoint.fresh(generated_at)
            atomic_json(args.output, checkpoint.envelope("acquisition", checkpoint.binding, checkpoint.payload))
            atomic_json(args.diagnostics_output, {"schema_version": 1, "diagnostics": diagnostics})
            progress("completion", complete=True, phase="acquire")
            return 0
        candidate, diagnostics = build_candidate(
            api=api, config=config, mode=args.mode, generated_at=generated_at,
            previous_records=previous, mirror_root=args.mirror_root,
            repository_workers=args.repository_workers,
            progress=progress,
            checkpoint=checkpoint, validation_only=args.phase == "validate", work_budget=work_budget,
        )
        if checkpoint:
            checkpoint.now = datetime.now(timezone.utc)
            checkpoint.fresh(generated_at)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.diagnostics_output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(canonical_json(candidate))
        args.diagnostics_output.write_bytes(canonical_json({"schema_version": 1, "diagnostics": diagnostics}))
        progress("completion", complete=candidate["complete"], records=len(candidate["records"]),
                 diagnostics=len(diagnostics))
        if not candidate["complete"]:
            print(f"Discovery scan incomplete: {len(diagnostics)} diagnostics; previous index must remain active", file=sys.stderr)
            return 3
        print(f"Discovery scan complete: {len(candidate['records'])} records")
        return 0
    except CheckpointYield as error:
        try:
            # Even a first-request rate limit must retain its observation time
            # and pending queue for the next slice's immutable upload.
            checkpoint.now = datetime.now(timezone.utc)
            checkpoint.fresh(checkpoint.generated_at)
            checkpoint.save_acquisition()
            if checkpoint.validation_binding is not None:
                checkpoint.save_validation()
        except (DiscoveryError, PublicationError, OSError, ValueError) as checkpoint_error:
            progress("completion", complete=False, error_type=type(checkpoint_error).__name__)
            print(f"Discovery checkpoint save failed: {checkpoint_error}", file=sys.stderr)
            return 1
        progress("checkpoint_yield", phase=args.phase, reason=str(error))
        return 4
    except (DiscoveryError, PublicationError, OSError, ValueError, jsonschema.SchemaError) as error:
        progress("completion", complete=False, error_type=type(error).__name__)
        print(f"Discovery build failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
