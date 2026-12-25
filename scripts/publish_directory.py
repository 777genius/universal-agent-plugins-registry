#!/usr/bin/env python3
"""Turn one signed Directory snapshot and one built site into one atomic push.

Standard library, Git and OpenSSL only: the publishing job installs nothing.
Nothing reaches the ledger until every gate has passed, so a failed run leaves
no staged state behind and never blocks the next one.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
from contextlib import contextmanager
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, Iterator, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
import directory_publication_cas as cas
import verify_released_cli_directory_parity as parity
from directory_feed_contract import LEGACY_FEED
from directory_publication import (
    MAX_ENVELOPE_BYTES, MAX_LATEST_BYTES, MAX_SNAPSHOT_BYTES, OPENSSL, PublicationError,
    atomic_write, canonical_json, load_feed_trusted_keys, parse_json_bytes, read_bytes_bounded,
    require, sha256_digest, validate_latest, verify_envelope,
)
from sequence_boundaries import parse_padded_public_sequence

FEED = LEGACY_FEED
FEED_ROOTS = frozenset({"registry", "discovery", "security"})
MAX_SITE_FILES = 20_000
MAX_SITE_BYTES = 100 << 20
MAX_SITE_ARCHIVE_BYTES = 105 << 20
SITE_PATH = re.compile(r"[A-Za-z0-9._~@%+=:,/-]+", re.ASCII)
GATE_PRODUCT = "context7"
SYSTEM_CA = Path("/etc/ssl/certs/ca-certificates.crt")


def ledger_state(ledger: Path) -> dict[str, str | int]:
    """Read the sequence floor from the immutable tags, never from the feed alone."""
    head = cas._git(ledger, ["rev-parse", "HEAD"]).stdout.strip()
    pattern = f"{FEED.sequence_tag_prefix}*"
    tags = sorted(cas._git(ledger, ["tag", "--list", pattern]).stdout.split())
    merged = sorted(cas._git(ledger, ["tag", "--merged", head, "--list", pattern]).stdout.split())
    require(bool(tags) and tags == merged, "sequence tags are missing or outside the ledger lineage")
    sequences = [parse_padded_public_sequence(tag.removeprefix(FEED.sequence_tag_prefix)) for tag in tags]
    require(sequences == list(range(1, len(tags) + 1)), "sequence tags are not contiguous")
    contract = json.loads(cas._git(ledger, ["show", f"{head}:{FEED.feed_path}/ledger-contract.json"]).stdout)
    cas._require_sha(contract["seed_commit"], "ledger seed commit")
    cas._git(ledger, ["merge-base", "--is-ancestor", contract["seed_commit"], head])
    return {"ledger_head": head, "seed_commit": contract["seed_commit"], "sequence_floor": sequences[-1]}


def import_site(repo: Path, archive: Path, digest: str) -> str:
    """Write the npm-built archive as a Git tree, trusting only plain site files."""
    body = read_bytes_bounded(archive, MAX_SITE_ARCHIVE_BYTES)
    require(sha256_digest(body) == digest, "site archive digest mismatch")
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:") as site, tempfile.TemporaryDirectory() as temporary:
        members = site.getmembers()
        require(0 < len(members) <= MAX_SITE_FILES, "site archive has an unexpected number of files")
        require(sum(member.size for member in members) <= MAX_SITE_BYTES, "site archive is too large")
        seen: set[str] = set()
        for member in members:
            path = member.name.casefold()
            segments = path.split("/")
            require(
                member.type == tarfile.REGTYPE and SITE_PATH.fullmatch(member.name) is not None
                and not any(part in {"", ".", "..", "hooks"} or part.startswith(("-", ".git")) for part in segments)
                and segments[0] not in FEED_ROOTS and path not in seen,
                f"site archive contains an unsafe entry: {member.name!r}",
            )
            seen.add(path)
        tree = Path(temporary) / "site"
        site.extractall(tree, filter="data")
        git_dir = cas._git(repo, ["rev-parse", "--absolute-git-dir"]).stdout.strip()
        environment = {**os.environ, "GIT_INDEX_FILE": str(Path(temporary) / "index")}
        cas._git(repo, [
            "-c", "core.autocrlf=false", "-c", "core.fileMode=false", "-c", "core.sparseCheckout=false",
            f"--git-dir={git_dir}", f"--work-tree={tree}", "add", "--all", "--force", str(tree),
        ], env=environment)
        return cas._git(repo, ["write-tree"], env=environment).stdout.strip()


def _commit(repo: Path, tree: str, parent: str, message: str, date: str) -> str:
    """Create a publisher commit that a job rerun reproduces exactly."""
    identity = {
        f"GIT_{role}_{field}": value for role in ("AUTHOR", "COMMITTER")
        for field, value in (("NAME", cas.MARKER_NAME), ("EMAIL", cas.MARKER_EMAIL), ("DATE", date))
    }
    return cas._git(repo, ["commit-tree", tree, "-p", parent], input_text=message + "\n",
                    env={**os.environ, **identity}).stdout.strip()


def read_feed(feed: Path) -> tuple[dict, bytes, dict]:
    latest = parse_json_bytes(read_bytes_bounded(feed / "latest.json", MAX_LATEST_BYTES), "latest pointer", max_bytes=MAX_LATEST_BYTES)
    validate_latest(latest, validate_schema=False)
    snapshot = read_bytes_bounded(feed / latest["snapshot_path"], MAX_SNAPSHOT_BYTES)
    envelope = parse_json_bytes(read_bytes_bounded(feed / latest["envelope_path"], MAX_ENVELOPE_BYTES), "envelope", max_bytes=MAX_ENVELOPE_BYTES)
    return latest, snapshot, envelope


def assemble(
    ledger: Path, *, ledger_head: str, source_commit: str, snapshot_digest: str,
    trusted_keys: Path, site: Path, site_digest: str,
) -> dict[str, str | int]:
    """Commit the signer's output and the site on top of the prepared ledger head."""
    require(cas._git(ledger, ["rev-parse", "HEAD"]).stdout.strip() == ledger_head, "ledger checkout is not the prepared head")
    latest, body, envelope = read_feed(ledger / FEED.feed_path)
    require(sha256_digest(body) == snapshot_digest, "signed snapshot differs from the prepared snapshot")
    verify_envelope(body, envelope, load_feed_trusted_keys(trusted_keys), validate_schema=False)
    snapshot = json.loads(body)
    sequence = snapshot["sequence"]
    require(snapshot["source_commit"] == source_commit, "signed snapshot names another source commit")
    require(sequence == latest["sequence"] == envelope["sequence"], "signed artifacts disagree on the sequence")

    cas._git(ledger, ["add", "--", FEED.feed_path])
    signed = _commit(ledger, cas._git(ledger, ["write-tree"]).stdout.strip(), ledger_head,
                     "chore(directory): publish signed snapshot", snapshot["generated_at"])
    cas.validate_signed_directory_append(ledger, ledger_head, signed, f"{FEED.sequence_ref_prefix}{sequence:020d}")
    site_tree = import_site(ledger, site, site_digest)
    tree = cas._replace_root_entries(ledger, site_tree, signed, {name.encode() for name in FEED_ROOTS})
    materialized = _commit(ledger, tree, signed, "chore(directory): materialize signed production site", snapshot["generated_at"])
    cas.validate_materialized_descendant(ledger, materialized, signed)
    return {"ledger_head": ledger_head, "signed": signed, "materialized": materialized,
            "sequence": sequence, "snapshot_digest": snapshot_digest}


def publish(
    repo: Path, remote: str, *, ledger_head: str, signed: str, materialized: str, sequence: int,
    attempts: int = 5, push_runner: Callable[[Sequence[str]], object] | None = None,
) -> cas.RebasedPublication:
    """Move ledger, sequence tag and production tag together, or none of them.

    Discovery and Security may append to the ledger at any time; the prepared
    commits are then rebuilt on the new head. Remote refs, never the transport
    reply, decide the outcome, so a lost reply or a job rerun is harmless.
    """
    sequence_tag = f"{FEED.sequence_ref_prefix}{sequence:020d}"

    def rebuild(head: str) -> tuple[str, str]:
        return cas.reassemble_materialization(
            repo, ledger_old=ledger_head, prepared_signed=signed, prepared_materialized=materialized,
            ledger_head=head, sequence_tag=sequence_tag, remote=remote,
        )

    def is_ancestor(older: str, newer: str) -> bool:
        return cas._git(repo, ["merge-base", "--is-ancestor", older, newer], check=False).returncode == 0

    pushed = False
    # One extra pass only reads the refs, to learn the outcome of the last push.
    for attempt in range(attempts + 1):
        try:
            state = cas.read_ref_state(repo, remote, FEED.production_ref, FEED.ledger_ref, sequence_tag)
            production, head, tagged = state.main, state.ledger, state.sequence_tag
            if production is None or head is None:
                raise cas.CasError("ledger branch or production tag is missing")
            cas._git(repo, ["fetch", "--no-tags", remote, *{oid for oid in (production, head, tagged) if oid}])
        except subprocess.CalledProcessError:
            continue
        if tagged is not None:
            expected = rebuild(cas._git(repo, ["rev-parse", f"{tagged}^"]).stdout.strip())
            if tagged != expected[0] or not is_ancestor(expected[1], production) or not is_ancestor(expected[1], head):
                raise cas.CasError(f"sequence {sequence} already names another publication")
            return cas.RebasedPublication("published" if pushed else "committed", *expected, head)
        if not is_ancestor(production, head):
            raise cas.CasError("production tag is outside the ledger lineage")
        if attempt == attempts:
            break
        new_signed, new_materialized = rebuild(head)
        arguments = [
            "-c", "core.hooksPath=/dev/null", "push", "--atomic",
            f"--force-with-lease={FEED.ledger_ref}:{head}",
            f"--force-with-lease={sequence_tag}:",
            f"--force-with-lease={FEED.production_ref}:{production}",
            remote,
            f"{new_materialized}:{FEED.ledger_ref}", f"{new_signed}:{sequence_tag}",
            f"{new_materialized}:{FEED.production_ref}",
        ]
        pushed = True
        if push_runner is not None:
            push_runner(arguments)
        else:
            completed = cas._git(repo, arguments, check=False)
            if completed.returncode != 0:
                print(completed.stderr, file=sys.stderr)
    raise cas.CasError("publication push did not reach the remote; no ref was changed by this run")


@contextmanager
def https_feed(feed: Path, scratch: Path) -> Iterator[tuple[str, Path]]:
    """Serve a feed on localhost and yield its origin and temporary certificate."""
    key, certificate, root = scratch / "server.key", scratch / "server.pem", scratch / "origin"
    subprocess.run([
        OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost", "-keyout", str(key), "-out", str(certificate),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    (root / "registry/schemas").mkdir(parents=True)
    (root / FEED.feed_path).symlink_to(feed.resolve(), target_is_directory=True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=str(root)))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"https://localhost:{server.server_port}/{FEED.feed_path}/", certificate
    finally:
        server.shutdown()
        server.server_close()


def gate(feed: Path, cli: Path, cli_digest: str, cli_version: str, user: str, renewal: bool = False) -> None:
    """Make a released CLI, running as a throwaway user, resolve the exact feed.

    A renewal repeats published content, so it does not wait for the upstream
    package that the dry-run install downloads.
    """
    require("sha256:" + hashlib.sha256(cli.read_bytes()).hexdigest() == cli_digest, "released CLI digest mismatch")
    latest, body, _envelope = read_feed(feed)
    as_user = ["sudo", "-n", "-u", user, "--"]
    with tempfile.TemporaryDirectory() as private, tempfile.TemporaryDirectory(dir="/tmp") as shared:
        root = Path(shared)
        root.chmod(0o755)
        (root / "bin").mkdir(mode=0o755)
        shutil.copy(cli, root / "bin/agentplugins")
        # The CLI selects Cursor only through an editor binary; it never runs it.
        (root / "bin/cursor").write_text("#!/bin/sh\nexit 0\n")
        for program in ("agentplugins", "cursor"):
            (root / "bin" / program).chmod(0o755)
        (root / "run").mkdir()
        (root / "run").chmod(0o1777)
        home = root / "run/home"
        subprocess.run([*as_user, "mkdir", "-m", "0755", "-p", str(home), str(home / ".cursor"), str(home / "tmp")], check=True, cwd="/")
        with https_feed(feed, Path(private)) as (origin, certificate):
            authorities = root / "authorities.pem"
            authorities.write_bytes(SYSTEM_CA.read_bytes() + certificate.read_bytes())
            authorities.chmod(0o644)
            environment = {
                "PATH": f"{root}/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": home, "TMPDIR": home / "tmp",
                "AGENTPLUGINS_HOME": home / "state", "AGENTPLUGINS_DIRECTORY_ORIGIN": origin,
                "SSL_CERT_FILE": authorities, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "CI": "true",
            }
            isolated = [*as_user, "env", "-i", f"--chdir={home}", *(f"{name}={value}" for name, value in environment.items())]

            def run(*arguments: str) -> str:
                completed = subprocess.run([*isolated, str(root / "bin/agentplugins"), *arguments], cwd="/", text=True,
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
                require(completed.returncode == 0, f"released CLI failed on {arguments[0]}: {completed.stdout[-2000:]}{completed.stderr[-2000:]}")
                return completed.stdout

            try:
                require(run("version").strip() == f"agentplugins {cli_version}", "released CLI reports another version")
                search = json.loads(run("search", GATE_PRODUCT, "--format", "json"))
                add = None if renewal else json.loads(
                    run("add", GATE_PRODUCT, "--dry-run", "--target", "cursor", "--format", "json"))
                require(renewal or isinstance(add, dict), "released CLI returned no dry-run result")
            finally:
                subprocess.run([*as_user, "rm", "-rf", str(home)], check=False, cwd="/")
    parity.verify(json.loads(body), search, add, sequence=latest["sequence"], snapshot_digest=sha256_digest(body),
                  product_id=GATE_PRODUCT, cli_version=cli_version)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    state = commands.add_parser("ledger-state", help="print the ledger head, seed and sequence floor as key=value")
    state.add_argument("--ledger", type=Path, required=True)
    build = commands.add_parser("assemble")
    build.add_argument("--ledger", type=Path, required=True)
    build.add_argument("--ledger-head", required=True)
    build.add_argument("--source-commit", required=True)
    build.add_argument("--snapshot-digest", required=True)
    build.add_argument("--trusted-keys", type=Path, required=True)
    build.add_argument("--site", type=Path, required=True)
    build.add_argument("--site-digest", required=True)
    build.add_argument("--output", type=Path, required=True)
    check = commands.add_parser("gate")
    check.add_argument("--feed", type=Path, required=True)
    check.add_argument("--cli", type=Path, required=True)
    check.add_argument("--cli-digest", required=True)
    check.add_argument("--cli-version", required=True)
    check.add_argument("--user", required=True, help="unprivileged system user that runs the CLI")
    check.add_argument("--renewal", action="store_true", help="the content is unchanged; skip the dry-run install")
    push = commands.add_parser("push")
    push.add_argument("--ledger", type=Path, required=True)
    push.add_argument("--remote", required=True)
    push.add_argument("--publication", type=Path, required=True, help="output of assemble")
    args = parser.parse_args()
    try:
        if args.command == "ledger-state":
            print("\n".join(f"{name}={value}" for name, value in ledger_state(args.ledger).items()))
        elif args.command == "assemble":
            result = assemble(
                args.ledger, ledger_head=args.ledger_head, source_commit=args.source_commit,
                snapshot_digest=args.snapshot_digest, trusted_keys=args.trusted_keys,
                site=args.site, site_digest=args.site_digest,
            )
            atomic_write(args.output, canonical_json(result))
            print(f"assembled sequence {result['sequence']}: {result['materialized']}")
        elif args.command == "gate":
            gate(args.feed, args.cli, args.cli_digest, args.cli_version, args.user, args.renewal)
            print(f"released CLI {args.cli_version} accepts the feed")
        else:
            prepared = json.loads(args.publication.read_bytes())
            published = publish(args.ledger, args.remote, **{
                name: prepared[name] for name in ("ledger_head", "signed", "materialized", "sequence")
            })
            print(f"{published.status} sequence {prepared['sequence']}: {published.materialized}")
    except subprocess.CalledProcessError as error:
        print(f"publish-directory: {error}: {error.stderr}", file=sys.stderr)
        return 1
    except (OSError, PublicationError, cas.CasError, subprocess.SubprocessError, tarfile.TarError,
            KeyError, TypeError, ValueError) as error:
        print(f"publish-directory: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
