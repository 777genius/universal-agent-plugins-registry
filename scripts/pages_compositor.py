#!/usr/bin/env python3
"""Select the newest approved Directory and feeds for one serial Pages deploy."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable

if __package__:
    from . import directory_publication_cas as cas
    from .directory_deployment_contract import ROOT, load_modern_deployment_contract
    from .directory_feed_contract import DirectoryFeedContract, LEGACY_FEED, MODERN_FEED, fixed_feed
    from .directory_publication import PublicationError
else:
    import directory_publication_cas as cas
    from directory_deployment_contract import ROOT, load_modern_deployment_contract
    from directory_feed_contract import DirectoryFeedContract, LEGACY_FEED, MODERN_FEED, fixed_feed
    from directory_publication import PublicationError

CasError, PROMOTION_INTENT_PREFIX = cas.CasError, cas.PROMOTION_INTENT_PREFIX
_git, _require_sha = cas._git, cas._require_sha
_validate_feed_or_recovery, parse_promotion_intent = cas._validate_feed_or_recovery, cas.parse_promotion_intent
promotion_intent_ref, read_ref_state = cas.promotion_intent_ref, cas.read_ref_state
validate_materialized_descendant = cas.validate_materialized_descendant
validate_signed_directory_append = cas.validate_signed_directory_append


LEDGER_REF = "refs/heads/directory-publication-ledger"
PRODUCTION_REF = "refs/tags/directory-publication-schema-1-production"
INTENT_CREATION_RULESET = "Directory promotion intent publisher creation"
INTENT_IMMUTABLE_RULESET = "Directory promotion intent immutable"
DIRECTORY_PUBLISHER_APP_ID = 4684827
PAGES_FEED_SEQUENCES = 10
SEQUENCE_FILE = re.compile(r"([0-9]{20})(?:\.envelope)?\.json")


@dataclass(frozen=True)
class CompositionPlan:
    ledger_head: str
    directory_commit: str
    signed_commit: str
    sequence: int
    intent_ref: str | None
    intent_oid: str | None
    production_marker: str | None


@dataclass(frozen=True)
class CombinedCompositionPlan:
    legacy: CompositionPlan
    modern: CompositionPlan
    tree: str
    references_digest: str


def _combined_references(repo: Path, remote: str) -> dict[str, str]:
    patterns = [ref for feed in (LEGACY_FEED, MODERN_FEED)
                for ref in (feed.ledger_ref, feed.production_ref, feed.intent_ref_prefix + "*")]
    result = _git(repo, ["ls-remote", "--refs", remote, *patterns])
    references: dict[str, str] = {}
    for line in result.stdout.splitlines():
        fields = line.split("\t")
        if len(fields) != 2:
            raise CasError("combined composition returned malformed refs")
        oid, ref = fields
        _require_sha(oid, ref)
        if ref in references or not any(
            ref in (feed.ledger_ref, feed.production_ref)
            or re.fullmatch(re.escape(feed.intent_ref_prefix) + r"[0-9]{20}", ref)
            for feed in (LEGACY_FEED, MODERN_FEED)
        ):
            raise CasError("combined composition returned duplicate or unexpected refs")
        references[ref] = oid
    return references


def _overlay_modern_tree(repo: Path, base: str, modern: str) -> str:
    """Replace exactly the modern feed subtree, preserving every sibling byte."""
    donor = _git(repo, ["rev-parse", f"{modern}:{MODERN_FEED.feed_path}"]).stdout.strip()
    if _git(repo, ["cat-file", "-t", donor]).stdout.strip() != "tree":
        raise CasError("modern feed must be a real Git tree")
    for entry in _git(repo, ["ls-tree", "-r", donor]).stdout.splitlines():
        fields = entry.split(None, 3)
        if (len(fields) != 4 or fields[0:2] != ["100644", "blob"]
                or re.fullmatch(r"(?:latest\.json|ledger-contract\.json|snapshots/[0-9]{20}(?:\.envelope)?\.json)", fields[3]) is None):
            raise CasError("modern feed contains a non-public or non-regular artifact")

    def replace(tree: str | None, parts: list[bytes]) -> str:
        entries = cas._root_entries(repo, tree) if tree is not None else {}
        name = parts[0]
        if len(parts) == 1:
            child = donor
        else:
            previous = entries.get(name)
            header = previous.partition(b"\t")[0].split() if previous is not None else []
            if previous is not None and (len(header) != 3 or header[:2] != [b"040000", b"tree"]):
                raise CasError("composition ancestor is not a regular Git tree")
            child = replace(header[2].decode("ascii") if header else None, parts[1:])
        entries[name] = b"040000 tree " + child.encode("ascii") + b"\t" + name
        return cas._write_tree_entries(repo, entries)

    return replace(base, [part.encode("ascii") for part in MODERN_FEED.feed_path.split("/")])


def combine_composition(repo: Path, remote: str) -> CombinedCompositionPlan:
    """Compose two fixed authorities; never deploy the modern ledger wholesale."""
    load_modern_deployment_contract()  # No silent legacy-only fallback.
    before = _combined_references(repo, remote)
    legacy = select_composition(repo, remote, ROOT / LEGACY_FEED.deployment_contract_path)
    modern = select_composition(repo, remote, feed=MODERN_FEED)
    base = cas._replace_root_entries(repo, legacy.directory_commit, legacy.ledger_head,
                                     {b"discovery", b"security"})
    tree = _overlay_modern_tree(repo, base, modern.directory_commit)
    after = _combined_references(repo, remote)
    if before != after:
        raise CasError("combined composition became stale during selection")
    digest = "sha256:" + hashlib.sha256(json.dumps(after, sort_keys=True).encode("utf-8")).hexdigest()
    return CombinedCompositionPlan(legacy, modern, tree, digest)


def read_combined_plan(path: Path) -> CombinedCompositionPlan:
    value = json.loads(path.read_bytes())
    if not isinstance(value, dict) or set(value) != {"legacy", "modern", "tree", "references_digest"}:
        raise CasError("combined composition plan has invalid fields")
    return CombinedCompositionPlan(CompositionPlan(**value["legacy"]), CompositionPlan(**value["modern"]),
                                   value["tree"], value["references_digest"])


def require_current_combined_composition(repo: Path, remote: str, previous: CombinedCompositionPlan) -> None:
    if combine_composition(repo, remote) != previous:
        raise CasError("combined composition became stale before external deploy")


def _remote_refs(repo: Path, remote: str, *, feed: DirectoryFeedContract = LEGACY_FEED) -> dict[str, str]:
    fixed_feed(feed)
    result = _git(repo, ["ls-remote", "--refs", remote, feed.ledger_ref, feed.production_ref,
                         f"{feed.intent_ref_prefix}*"])
    refs: dict[str, str] = {}
    for line in result.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 2:
            raise CasError("remote returned a malformed Pages ref line")
        oid, ref = parts
        _require_sha(oid, ref)
        if ref in refs:
            raise CasError("remote returned a duplicate Pages ref")
        if ref not in (feed.ledger_ref, feed.production_ref) and not ref.startswith(feed.intent_ref_prefix):
            raise CasError("remote returned an unexpected Pages ref")
        refs[ref] = oid
    if feed.ledger_ref not in refs:
        raise CasError("production ledger branch is absent")
    return refs


def _fetch_commit(repo: Path, remote: str, oid: str) -> None:
    _require_sha(oid, "remote Pages commit")
    _git(repo, ["fetch", "--no-tags", remote, oid])
    if _git(repo, ["cat-file", "-t", oid]).stdout.strip() != "commit":
        raise CasError("remote Pages object is not a commit")


def _sequence(repo: Path, signed: str, *, feed: DirectoryFeedContract = LEGACY_FEED) -> int:
    fixed_feed(feed)
    latest = json.loads(_git(repo, ["show", f"{signed}:{feed.feed_path}/latest.json"]).stdout)
    sequence = latest.get("sequence")
    if not isinstance(sequence, int) or isinstance(sequence, bool) or not 1 <= sequence <= 9_007_199_254_740_991:
        raise CasError("Directory sequence is invalid")
    return sequence


def _require_sequence_tag(
    repo: Path, remote: str, signed: str, sequence: int, *, feed: DirectoryFeedContract = LEGACY_FEED,
) -> None:
    fixed_feed(feed)
    tag = f"{feed.sequence_ref_prefix}{sequence:020d}"
    observed = read_ref_state(repo, remote, "refs/heads/__unused-main", "refs/heads/__unused-ledger", tag).sequence_tag
    if observed != signed:
        raise CasError("Directory sequence tag does not name the signed commit")


def _validate_later_ledger(
    repo: Path, remote: str, directory: str, head: str, *, feed: DirectoryFeedContract = LEGACY_FEED,
) -> None:
    fixed_feed(feed)
    if _git(repo, ["merge-base", "--is-ancestor", directory, head], check=False).returncode != 0:
        raise CasError("approved Directory is not in the current ledger lineage")
    previous = directory
    pending_signed = False
    for descendant in _git(repo, ["rev-list", "--reverse", "--ancestry-path", f"{directory}..{head}"]).stdout.splitlines():
        if _git(repo, ["show", "-s", "--format=%P", descendant]).stdout.strip().split() != [previous]:
            raise CasError("Pages ledger history is not linear")
        message = _git(repo, ["show", "-s", "--format=%B", descendant]).stdout
        if pending_signed:
            validate_materialized_descendant(repo, descendant, previous, feed=feed)
            pending_signed = False
        elif message == "chore(directory): publish signed snapshot\n\n":
            sequence = _sequence(repo, descendant, feed=feed)
            _require_sequence_tag(repo, remote, descendant, sequence, feed=feed)
            validate_signed_directory_append(
                repo, previous, descendant,
                f"{feed.sequence_ref_prefix}{sequence:020d}", feed=feed,
            )
            pending_signed = True
        else:
            if feed is MODERN_FEED:
                raise CasError("modern ledger contains a foreign feed append")
            match = re.fullmatch(r"chore\((discovery|security)\): publish sequence ([1-9][0-9]*)\n\n", message)
            if match is None:
                raise CasError("Pages ledger contains an unsupported append")
            _validate_feed_or_recovery(repo, remote, previous, descendant)
            index_feed, raw_sequence = match.groups()
            tag = f"refs/tags/{index_feed}-index-sequence-{int(raw_sequence):020d}"
            observed = read_ref_state(
                repo, remote, "refs/heads/__unused-main", "refs/heads/__unused-ledger", tag,
            ).sequence_tag
            if observed != descendant:
                raise CasError("feed sequence tag does not name its ledger append")
        previous = descendant
    if pending_signed:
        raise CasError("Pages ledger ends at an unmaterialized signed commit")


def select_composition(
    repo: Path, remote: str, contract: Path | None = None, *, feed: DirectoryFeedContract = LEGACY_FEED,
) -> CompositionPlan:
    """Re-read after the Pages lock; older queued callers never pin older bytes."""
    fixed_feed(feed)
    if feed is MODERN_FEED:
        if contract is not None:
            raise CasError("modern composition uses only its fixed reviewed deployment contract")
        config = load_modern_deployment_contract()
    else:
        config = json.loads(contract.read_text(encoding="utf-8"))
    if config.get("marker_ref") != feed.production_ref:
        raise CasError("production marker contract differs from Pages compositor")
    bootstrap = config.get("bootstrap_ledger_commit" if feed is MODERN_FEED else "bootstrap_materialized_commit")
    _require_sha(bootstrap, "bootstrap production commit")
    refs = _remote_refs(repo, remote, feed=feed)
    head = refs[feed.ledger_ref]
    marker = refs.get(feed.production_ref, None if feed is MODERN_FEED else bootstrap)
    _fetch_commit(repo, remote, head)
    if marker is not None:
        _fetch_commit(repo, remote, marker)
    _fetch_commit(repo, remote, bootstrap)
    if _git(repo, ["merge-base", "--is-ancestor", marker or bootstrap, head], check=False).returncode != 0:
        raise CasError("production marker is not in current ledger lineage")
    intents: list[tuple[int, str, str]] = []
    for ref, oid in refs.items():
        if ref.startswith(feed.intent_ref_prefix):
            match = re.fullmatch(re.escape(feed.intent_ref_prefix) + r"([0-9]{20})", ref)
            if match is None:
                raise CasError("malformed protected promotion intent ref")
            intents.append((int(match.group(1)), ref, oid))
    intents.sort()
    selected = marker
    signed = _git(repo, ["rev-parse", f"{marker}^"]).stdout.strip() if marker is not None else None
    chosen_ref: str | None = None
    chosen_oid: str | None = None
    previous_intent = bootstrap
    approved_targets: set[str] = set()
    for sequence, ref, oid in intents:
        _require_sha(oid, "remote promotion intent")
        _git(repo, ["fetch", "--no-tags", remote, oid])
        intent = parse_promotion_intent(repo, ref, oid, feed=feed)
        target = str(intent["materialized"])
        if intent["sequence"] != sequence:
            raise CasError("promotion intent sequence is inconsistent")
        if _git(repo, ["merge-base", "--is-ancestor", previous_intent, target], check=False).returncode != 0:
            raise CasError("promotion intents are not monotonic")
        _require_sequence_tag(repo, remote, str(intent["signed"]), sequence, feed=feed)
        approved_targets.add(target)
        previous_intent = target
        selected = target
        signed = str(intent["signed"])
        chosen_ref = ref
        chosen_oid = oid
    if feed is MODERN_FEED and (selected is None or not intents or (marker is not None and marker not in approved_targets)):
        raise CasError("modern publication requires an approved immutable intent; a seed is not production")
    if marker is not None and intents and _git(repo, ["merge-base", "--is-ancestor", selected, marker], check=False).returncode == 0:
        # Historical intents remain immutable after the production marker has
        # caught up. A late old tag cannot select an older site.
        selected = marker
        signed = _git(repo, ["rev-parse", f"{marker}^"]).stdout.strip()
        chosen_ref = None
        chosen_oid = None
    elif marker is not None and _git(repo, ["merge-base", "--is-ancestor", marker, selected], check=False).returncode != 0:
        raise CasError("latest intent and production marker diverge")
    if _git(repo, ["merge-base", "--is-ancestor", selected, head], check=False).returncode != 0:
        raise CasError("selected Directory intent is outside current ledger")
    sequence = _sequence(repo, signed, feed=feed)
    _require_sequence_tag(repo, remote, signed, sequence, feed=feed)
    validate_materialized_descendant(repo, selected, signed, feed=feed)
    lineage_start = bootstrap if feed is MODERN_FEED else selected
    _validate_later_ledger(repo, remote, lineage_start, head, feed=feed)
    return CompositionPlan(head, selected, signed, sequence, chosen_ref, chosen_oid, marker)


def require_current_composition(
    repo: Path, remote: str, contract: Path | None, previous: CompositionPlan,
    *, feed: DirectoryFeedContract = LEGACY_FEED,
) -> None:
    current = select_composition(repo, remote, contract, feed=feed)
    if current != previous:
        raise CasError("Pages composition became stale before external deploy")


def copy_recent_feed(source: Path, target: Path, keep: int = PAGES_FEED_SEQUENCES) -> None:
    """Replace a deployed feed with its newest sequences; the ledger keeps all."""
    files = [path.relative_to(source) for path in source.rglob("*") if path.is_file()]
    sequences = {path: match.group(1) for path in files if (match := SEQUENCE_FILE.fullmatch(path.name))}
    recent = set(sorted(set(sequences.values()))[-keep:])
    selected = [path for path in files if path not in sequences or sequences[path] in recent]
    latest = json.loads((source / "latest.json").read_bytes())
    named = {Path(value) for key, value in latest.items() if key.endswith("_path")}
    if not named or not named <= set(selected):
        raise CasError("latest feed pointer names an artifact outside the deployed sequences")
    if target.exists():
        shutil.rmtree(target)
    for path in selected:
        (target / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / path, target / path)


def _gh_json(path: str, token: str) -> object:
    result = subprocess.run(
        ["gh", "api", path], check=True, text=True, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, env={**os.environ, "GH_TOKEN": token},
    )
    return json.loads(result.stdout)


def require_protected_intent_policy(
    repository: str, token: str, *, fetch: Callable[[str, str], object] = _gh_json,
    feed: DirectoryFeedContract = LEGACY_FEED,
) -> None:
    """Treat intent tags as approval only while exact owner rulesets are active."""
    fixed_feed(feed)
    app_id = DIRECTORY_PUBLISHER_APP_ID
    prefix = ""
    if feed is MODERN_FEED:
        app_id = load_modern_deployment_contract()["publisher_app_id"]
        prefix = "Modern "
    if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository) is None or not token:
        raise CasError("GitHub intent policy request is invalid")
    summaries = fetch(f"repos/{repository}/rulesets?includes_parents=false", token)
    if not isinstance(summaries, list):
        raise CasError("GitHub intent ruleset listing is invalid")
    required = {
        prefix + INTENT_CREATION_RULESET: (
            {"creation"},
            [{"actor_id": app_id, "actor_type": "Integration", "bypass_mode": "always"}],
        ),
        prefix + INTENT_IMMUTABLE_RULESET: ({"update", "deletion"}, []),
    }
    for name, (expected_rules, expected_bypass) in required.items():
        matching = [item for item in summaries if isinstance(item, dict) and item.get("name") == name]
        if len(matching) != 1 or not isinstance(matching[0].get("id"), int):
            raise CasError(f"required intent ruleset is missing or ambiguous: {name}")
        detail = fetch(f"repos/{repository}/rulesets/{matching[0]['id']}", token)
        if not isinstance(detail, dict):
            raise CasError(f"intent ruleset detail is invalid: {name}")
        conditions = detail.get("conditions")
        ref_name = conditions.get("ref_name") if isinstance(conditions, dict) else None
        rules = detail.get("rules")
        actual_rules = {rule.get("type") for rule in rules} if isinstance(rules, list) and all(isinstance(rule, dict) for rule in rules) else None
        if (detail.get("id") != matching[0]["id"] or detail.get("name") != name
                or detail.get("source_type") != "Repository" or detail.get("source") != repository
                or detail.get("target") != "tag" or detail.get("enforcement") != "active"
                or ref_name != {"include": [f"{feed.intent_ref_prefix}*"], "exclude": []}
                or actual_rules != expected_rules):
            raise CasError(f"intent ruleset does not enforce the approved contract: {name}")
        # GitHub omits bypass_actors for a read-only token. The owner verifies
        # the exact bypass lists at cutover with an administration-capable gh
        # session; an API response that does include them must still match.
        if "bypass_actors" in detail and detail["bypass_actors"] != expected_bypass:
            raise CasError(f"intent ruleset bypass policy differs from owner-approved contract: {name}")


def main(*, feed: DirectoryFeedContract = LEGACY_FEED) -> int:
    fixed_feed(feed)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan")
    plan.add_argument("--repo", type=Path, default=Path.cwd())
    plan.add_argument("--remote", default="origin")
    if feed is LEGACY_FEED:
        plan.add_argument("--contract", type=Path, required=True)
    plan.add_argument("--output", type=Path, required=True)
    current = commands.add_parser("require-current")
    current.add_argument("--repo", type=Path, default=Path.cwd())
    current.add_argument("--remote", default="origin")
    if feed is LEGACY_FEED:
        current.add_argument("--contract", type=Path, required=True)
    current.add_argument("--plan", type=Path, required=True)
    recent = commands.add_parser("copy-recent-feed")
    recent.add_argument("--source", type=Path, required=True)
    recent.add_argument("--target", type=Path, required=True)
    policy = commands.add_parser("require-intent-policy")
    policy.add_argument("--repository", required=True)
    args = parser.parse_args()
    try:
        if feed is MODERN_FEED:
            load_modern_deployment_contract()
        if args.command == "plan":
            selected = (combine_composition(args.repo, args.remote) if feed is MODERN_FEED
                        else select_composition(args.repo, args.remote, args.contract))
            args.output.write_text(json.dumps(asdict(selected), sort_keys=True) + "\n", encoding="utf-8")
        elif args.command == "require-current":
            if feed is MODERN_FEED:
                require_current_combined_composition(args.repo, args.remote, read_combined_plan(args.plan))
            else:
                previous = CompositionPlan(**json.loads(args.plan.read_text(encoding="utf-8")))
                require_current_composition(args.repo, args.remote, args.contract, previous)
        elif args.command == "copy-recent-feed":
            copy_recent_feed(args.source, args.target)
        else:
            require_protected_intent_policy(args.repository, os.environ.get("GH_TOKEN", ""))
            if feed is MODERN_FEED:
                require_protected_intent_policy(args.repository, os.environ.get("GH_TOKEN", ""), feed=feed)
    except (CasError, KeyError, OSError, ValueError, PublicationError, subprocess.SubprocessError) as error:
        print(f"pages-compositor: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
