"""Prove the one-push Directory publication against a real local bare remote."""

from __future__ import annotations

import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
FIXTURES = ROOT / "tests" / "fixtures" / "directory-publication"
sys.path.insert(0, str(SCRIPTS))
import directory_publication as publication
import directory_publication_cas as cas
import publish_directory


FEED = "registry/schemas/1"
LEDGER = "refs/heads/directory-publication-ledger"
PRODUCTION = "refs/tags/directory-publication-schema-1-production"
TAG = "refs/tags/directory-publication-schema-1-sequence-{:020d}"
KEYS = FIXTURES / "trusted-keys.json"
SITE = {"index.html": b"<html>new</html>\n", "plugins/index.html": b"<html>plugins</html>\n", ".nojekyll": b""}


def git(repo: Path, *arguments: str) -> str:
    return cas._git(repo, ["-c", "core.hooksPath=/dev/null", "-c", "user.name=test", "-c", "user.email=test@example.invalid", *arguments]).stdout.strip()


def archive(path: Path, files: dict[str, bytes], *extra: tarfile.TarInfo) -> str:
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as output:
        for name, body in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(body)
            output.addfile(member, io.BytesIO(body))
        for member in extra:
            output.addfile(member)
    return publication.sha256_digest(path.read_bytes())


class PublishDirectoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        """Build a ledger holding a real signed and materialized sequence 1."""
        cls.shared = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.shared.cleanup)
        template = Path(cls.shared.name) / "template"
        ledger, remote = template / "ledger", template / "remote.git"
        git(template.parent, "init", "-q", str(ledger))
        (ledger / "old.html").write_text("old site\n")
        git(ledger, "add", ".")
        git(ledger, "commit", "-qm", "seed")
        cls.seed = git(ledger, "rev-parse", "HEAD")
        cls.sign(ledger, template / "one.json", "run-1", "2026-08-20T00:00:00Z", "--initialize-ledger")
        git(ledger, "add", ".")
        git(ledger, "commit", "-qm", "chore(directory): publish signed snapshot")
        git(ledger, "tag", TAG.format(1).removeprefix("refs/tags/"))
        git(ledger, "commit", "-q", "--allow-empty", "-m", "chore(directory): materialize signed production site")
        cls.head = git(ledger, "rev-parse", "HEAD")
        git(template, "init", "-q", "--bare", str(remote))
        git(ledger, "push", "-q", str(remote), f"HEAD:{LEDGER}", f"HEAD:{PRODUCTION}", f"HEAD~1:{TAG.format(1)}", f"{cls.seed}:refs/heads/main")

    @classmethod
    def candidate(cls, path: Path, publication_id: str) -> str:
        value = json.loads((FIXTURES / "candidate.json").read_bytes())
        value["publication_id"] = publication_id
        value["distributions"][0]["status"] = "suspended"
        for evidence in value["evidence"]:
            evidence["artifact"]["repository"] = "777genius/universal-agent-plugins"
            evidence["trust"] = {
                "kind": "github_actions", "source_ref": "refs/heads/main",
                "workflow": "777genius/universal-agent-plugins/.github/workflows/launch-evidence-e2e.yml",
                "source_digest": evidence["artifact"]["revision"],
            }
        path.write_bytes(publication.canonical_json(value))
        cls.source_commit = value["source_commit"]
        return publication.candidate_digest(path.read_bytes())

    @classmethod
    def sign(cls, ledger: Path, candidate: Path, publication_id: str, now: str, *arguments: str) -> None:
        digest = cls.candidate(candidate, publication_id)
        seeds = json.loads((FIXTURES / "test-private-seeds.json").read_bytes())
        subprocess.run([
            sys.executable, str(SCRIPTS / "sign_directory_publication.py"), "--candidate", str(candidate),
            "--candidate-digest", digest, "--config", str(ROOT / "registry/publication/config.json"),
            "--ledger", str(ledger), "--trusted-keys", str(KEYS), "--key-id", "test-current", "--now", now,
            "--result", str(candidate) + ".result", "--ledger-seed-commit", cls.seed, *arguments,
        ], check=True, capture_output=True, text=True, env={"DIRECTORY_ED25519_PRIVATE_KEY": seeds["test-current"]})

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "case"
        shutil.copytree(Path(self.shared.name) / "template", self.root)
        self.ledger, self.remote = self.root / "ledger", self.root / "remote.git"
        self.site = self.root / "site.tar"
        self.site_digest = archive(self.site, SITE)

    def signed_snapshot(self, publication_id: str = "run-2", now: str = "2026-08-27T00:00:00Z", floor: int = 1) -> Path:
        self.sign(self.ledger, self.root / "next.json", publication_id, now, "--ledger-sequence-floor", str(floor))
        return self.ledger / FEED / f"snapshots/{floor + 1:020d}.json"

    def assemble(self, snapshot: Path, **overrides: object) -> dict:
        arguments = {
            "ledger_head": git(self.ledger, "rev-parse", "HEAD"), "source_commit": self.source_commit,
            "snapshot_digest": publication.sha256_digest(snapshot.read_bytes()), "trusted_keys": KEYS,
            "site": self.site, "site_digest": self.site_digest, **overrides,
        }
        prepared = publish_directory.assemble(self.ledger, **arguments)  # type: ignore[arg-type]
        del prepared["snapshot_digest"]
        return prepared

    def publish(self, prepared: dict, **options: object) -> cas.RebasedPublication:
        return publish_directory.publish(self.ledger, str(self.remote), **prepared, **options)  # type: ignore[arg-type]

    def refs(self) -> dict[str, str]:
        return dict(reversed(line.split()) for line in git(self.remote, "show-ref").splitlines())  # type: ignore[misc]

    def append_discovery(self) -> str:
        """Publish one Discovery sequence from another clone, as its workflow does."""
        clone = self.root / "discovery"
        git(self.root, "clone", "-q", "--branch", "directory-publication-ledger", str(self.remote), str(clone))
        stem = f"{1:020d}"
        for path in ("latest.json", f"search/{stem}.json", f"snapshots/{stem}.json", f"snapshots/{stem}.envelope.json"):
            (clone / "discovery" / path).parent.mkdir(parents=True, exist_ok=True)
            (clone / "discovery" / path).write_text(path)
        git(clone, "add", ".")
        git(clone, "commit", "-qm", "chore(discovery): publish sequence 1")
        git(clone, "push", "-q", "origin", f"HEAD:{LEDGER}")
        return git(clone, "rev-parse", "HEAD")

    def assert_published(self, before: dict[str, str], result: cas.RebasedPublication, sequence: int = 2) -> None:
        self.assertEqual(self.refs(), {
            **before, LEDGER: result.materialized, PRODUCTION: result.materialized, TAG.format(sequence): result.signed,
        })

    def test_builder_predicts_the_exact_bytes_that_the_signer_signs(self) -> None:
        candidate, output = self.root / "candidate.json", self.root / "snapshot.json"
        digest = self.candidate(candidate, "run-2")
        arguments = [
            sys.executable, str(SCRIPTS / "directory_snapshot.py"), "--candidate", str(candidate),
            "--candidate-digest", digest, "--trusted-keys", str(KEYS), "--ledger", str(self.ledger),
            "--ledger-seed-commit", self.seed, "--ledger-sequence-floor", "1",
            "--now", "2026-08-27T00:00:00Z", "--output", str(output),
        ]
        printed = subprocess.run(arguments, check=True, capture_output=True, text=True).stdout.strip()
        signed = self.signed_snapshot()
        self.assertEqual(output.read_bytes(), signed.read_bytes())
        self.assertEqual(printed, publication.sha256_digest(signed.read_bytes()))

    def test_one_push_moves_exactly_three_refs_and_a_rerun_changes_nothing(self) -> None:
        self.assertEqual(publish_directory.ledger_state(self.ledger), {
            "ledger_head": self.head, "seed_commit": self.seed, "sequence_floor": 1,
        })
        before, snapshot = self.refs(), self.signed_snapshot()
        prepared = self.assemble(snapshot)
        result = self.publish(prepared)
        self.assertEqual(result.status, "published")
        self.assert_published(before, result)
        self.assertEqual(
            set(git(self.remote, "ls-tree", "-r", "--name-only", result.materialized).splitlines()) - set(SITE),
            {f"{FEED}/latest.json", f"{FEED}/ledger-contract.json", *(
                f"{FEED}/snapshots/{sequence:020d}{suffix}" for sequence in (1, 2) for suffix in (".json", ".envelope.json")
            )},
        )
        after = self.refs()
        self.assertEqual(self.assemble(snapshot), prepared)  # A job rerun rebuilds the same commits.
        self.assertEqual(self.publish(prepared).status, "committed")
        self.assertEqual(self.refs(), after)

    def test_a_feed_that_wins_the_race_is_kept_and_the_publication_is_rebased(self) -> None:
        before, prepared = self.refs(), self.assemble(self.signed_snapshot())
        appended: list[str] = []

        def race(arguments) -> None:  # type: ignore[no-untyped-def]
            if not appended:
                appended.append(self.append_discovery())
            cas._git(self.ledger, arguments, check=False)

        result = self.publish(prepared, push_runner=race)
        self.assert_published(before, result)
        self.assertEqual(git(self.remote, "rev-parse", f"{result.signed}^"), appended[0])
        self.assertIn("discovery/latest.json", git(self.remote, "ls-tree", "-r", "--name-only", result.materialized))
        self.assertEqual(
            git(self.remote, "rev-parse", f"{result.materialized}:registry"),
            git(self.ledger, "rev-parse", f"{prepared['materialized']}:registry"),
        )
        # A rerun stays green after later feeds have moved the ledger again.
        clone = self.root / "discovery"
        git(clone, "fetch", "-q", "origin", LEDGER)
        git(clone, "checkout", "-q", "--detach", "FETCH_HEAD")
        git(clone, "commit", "-q", "--allow-empty", "-m", "later feed")
        git(clone, "push", "-q", "origin", f"HEAD:{LEDGER}")
        self.assertEqual(self.publish(prepared).status, "committed")

    def test_a_lost_push_reply_is_resolved_from_the_remote_refs(self) -> None:
        before, prepared = self.refs(), self.assemble(self.signed_snapshot())
        calls: list[object] = []

        def lose_reply(arguments) -> bool:  # type: ignore[no-untyped-def]
            calls.append(cas._git(self.ledger, arguments))
            return False

        result = self.publish(prepared, push_runner=lose_reply)
        self.assertEqual((result.status, len(calls)), ("published", 1))
        self.assert_published(before, result)

    def test_a_rejected_ref_moves_nothing_and_does_not_block_the_next_run(self) -> None:
        before, prepared = self.refs(), self.assemble(self.signed_snapshot())
        hook = self.remote / "hooks/update"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text(f'#!/bin/sh\ntest "$1" != {PRODUCTION}\n')
        hook.chmod(0o755)
        with self.assertRaisesRegex(cas.CasError, "did not reach the remote"):
            self.publish(prepared, attempts=2)
        self.assertEqual(self.refs(), before)
        hook.unlink()
        self.assert_published(before, self.publish(prepared))

    def test_a_taken_sequence_conflicts_and_the_next_sequence_still_publishes(self) -> None:
        prepared = self.assemble(self.signed_snapshot("run-2"))
        git(self.ledger, "clean", "-fdq")
        git(self.ledger, "checkout", "-q", "--force", "--detach", self.head)
        self.publish(self.assemble(self.signed_snapshot("run-3", "2026-08-28T00:00:00Z")))
        before = self.refs()
        with self.assertRaisesRegex(cas.CasError, "already names another publication"):
            self.publish(prepared)
        self.assertEqual(self.refs(), before)
        git(self.ledger, "fetch", "-q", "--tags", str(self.remote), LEDGER)
        git(self.ledger, "checkout", "-q", "--force", "--detach", "FETCH_HEAD")
        self.assertEqual(publish_directory.ledger_state(self.ledger)["sequence_floor"], 2)
        following = self.assemble(self.signed_snapshot("run-4", "2026-08-29T00:00:00Z", floor=2))
        self.assert_published(before, self.publish(following), sequence=3)

    def test_assembly_rejects_tampered_signed_or_site_bytes(self) -> None:
        snapshot = self.signed_snapshot()
        zero = "sha256:" + "0" * 64
        production_keys = ROOT / "registry/publication/trusted-keys.json"
        for message, overrides in (
            ("differs from the prepared snapshot", {"snapshot_digest": zero}),
            ("another source commit", {"source_commit": "0" * 40}),
            ("unknown signing key", {"trusted_keys": production_keys}),
            ("archive digest mismatch", {"site_digest": zero}),
        ):
            with self.subTest(message), self.assertRaisesRegex(publication.PublicationError, message):
                self.assemble(snapshot, **overrides)
        link = tarfile.TarInfo("link")
        link.type, link.linkname = tarfile.SYMTYPE, "index.html"
        hostile = [({name: b"x"}, ()) for name in (
            "registry/schemas/1/latest.json", "Discovery/latest.json", "security", "../escape", "/absolute",
            "a//b", ".git/config", ".GitAttributes", "-option", "a\\b", "hooks/update",
        )]
        for files, extra in [*hostile, ({"a": b"1", "A": b"2"}, ()), (SITE, (link,))]:
            digest = archive(self.site, files, *extra)
            with self.subTest(files=list(files)), self.assertRaisesRegex(publication.PublicationError, "unsafe entry"):
                self.assemble(snapshot, site_digest=digest)

    def test_a_missing_sequence_tag_is_not_a_floor(self) -> None:
        git(self.ledger, "tag", TAG.format(3).removeprefix("refs/tags/"))
        with self.assertRaisesRegex(publication.PublicationError, "not contiguous"):
            publish_directory.ledger_state(self.ledger)


class DryRunWorkflowTests(unittest.TestCase):
    def test_dry_run_cannot_publish_or_displace_a_publication(self) -> None:
        workflows = ROOT / ".github/workflows"
        text = (workflows / "directory-publication-dry-run.yml").read_text()
        workflow = yaml.load(text, Loader=yaml.BaseLoader)
        self.assertEqual(set(workflow["on"]), {"workflow_dispatch"})
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertNotRegex(text, r"\$\{\{[^}]*\b(secrets|vars|github\.token)\b")
        for name, job in workflow["jobs"].items():
            with self.subTest(job=name):
                self.assertFalse({"environment", "permissions", "secrets", "uses", "concurrency"} & set(job))
                commands = "\n".join(step.get("run", "") for step in job["steps"])
                self.assertEqual("pnpm" in commands, name == "build_site")
                if name == "publish":
                    self.assertNotRegex(commands, r"\bpip\b")
        group = workflow["concurrency"]["group"]
        others = [path for path in workflows.glob("*.yml") if path.name != "directory-publication-dry-run.yml"]
        self.assertFalse([path.name for path in others if re.search(rf"group: {group}\b", path.read_text())])


if __name__ == "__main__":
    unittest.main()
