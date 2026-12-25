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

    def build(self, publication_id: str, now: str, *arguments: str, digest: str | None = None) -> tuple[dict[str, str], Path]:
        """Run the unsigned builder on the ledger, whose sequence 1 expires on 2026-09-19."""
        candidate, output = self.root / "candidate.json", self.root / f"{publication_id}-{now[:10]}.json"
        digest = digest or self.candidate(candidate, publication_id)
        printed = subprocess.run([
            sys.executable, str(SCRIPTS / "directory_snapshot.py"), "--candidate", str(candidate),
            "--candidate-digest", digest, "--trusted-keys", str(KEYS), "--ledger", str(self.ledger),
            "--ledger-seed-commit", self.seed, "--ledger-sequence-floor", "1",
            "--now", now, "--output", str(output), *arguments,
        ], check=True, capture_output=True, text=True).stdout
        return dict(line.split("=") for line in printed.splitlines()), output

    def test_builder_predicts_the_exact_bytes_that_the_signer_signs(self) -> None:
        printed, output = self.build("run-2", "2026-08-27T00:00:00Z", "--force")
        signed = self.signed_snapshot()
        self.assertEqual(output.read_bytes(), signed.read_bytes())
        self.assertEqual(printed, {
            "publish": "true", "sequence": "2", "renewal": "false", "snapshot_digest": publication.sha256_digest(signed.read_bytes()),
        })

    def test_unchanged_content_is_published_only_as_a_timely_renewal(self) -> None:
        for publication_id, now, expected in (
            ("run-2", "2026-08-27T00:00:00Z", {"publish": "false", "sequence": "1"}),  # 23 days left.
            ("run-2", "2026-08-31T00:00:00Z", {"publish": "true", "sequence": "2", "renewal": "true"}),  # 19 days left.
            ("run-2", "2026-09-25T00:00:00Z", {"publish": "true", "sequence": "2", "renewal": "true"}),  # Even after expiry.
            ("run-1", "2026-09-03T00:00:00Z", {"publish": "false", "sequence": "1"}),  # Rerun of the run that published sequence 1.
        ):
            with self.subTest(publication_id=publication_id, now=now):
                printed, output = self.build(publication_id, now)
                printed.pop("snapshot_digest", None)
                self.assertEqual(printed, expected)
                self.assertEqual(output.exists(), expected["publish"] == "true")

    def test_changed_content_is_published_immediately_and_is_not_a_renewal(self) -> None:
        candidate = self.root / "candidate.json"
        self.candidate(candidate, "run-2")
        value = json.loads(candidate.read_bytes())
        value["products"][0]["description"] += " Changed."
        candidate.write_bytes(publication.canonical_json(value))
        printed, _output = self.build("run-2", "2026-08-21T00:00:00Z", digest=publication.candidate_digest(candidate.read_bytes()))
        self.assertEqual((printed["publish"], printed["renewal"]), ("true", "false"))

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


class PublicationWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = (ROOT / ".github/workflows/directory-publication.yml").read_text()
        cls.workflow = yaml.load(cls.text, Loader=yaml.BaseLoader)
        cls.jobs = cls.workflow["jobs"]

    def test_the_flow_has_ordered_jobs_and_no_retired_mode(self) -> None:
        self.assertEqual(set(self.workflow["on"]), {"push", "schedule", "workflow_dispatch"})
        self.assertEqual(set(self.workflow["on"]["workflow_dispatch"]["inputs"]), {"force"})
        self.assertEqual({name: job.get("needs") for name, job in self.jobs.items()}, {
            "prepare": None, "build_site": "prepare", "publish": ["prepare", "build_site"],
            "deploy": ["prepare", "publish"], "verify_live": ["prepare", "deploy"], "keepalive": None,
        })
        # A skipped build_site also skips publish, which keeps its implicit success().
        self.assertEqual(self.jobs["build_site"]["if"], "needs.prepare.outputs.publish == 'true'")
        self.assertNotIn("if", self.jobs["publish"])
        for name in ("prepare", "keepalive"):
            self.assertIn("github.ref == 'refs/heads/main'", self.jobs[name]["if"])
        self.assertEqual(
            self.jobs["deploy"]["if"],
            "${{ !cancelled() && (needs.publish.result == 'success' "
            "|| (needs.prepare.outputs.publish == 'false' && github.event_name != 'schedule')) }}",
        )

    def test_the_daily_run_verifies_the_live_sequence_without_secrets(self) -> None:
        self.assertEqual(self.workflow["on"]["schedule"], [{"cron": "17 4 * * *"}])
        verify = self.jobs["verify_live"]
        self.assertEqual(
            verify["if"],
            "${{ !cancelled() && (needs.deploy.result == 'success' "
            "|| (needs.deploy.result == 'skipped' && needs.prepare.outputs.publish == 'false')) }}",
        )
        observe = verify["steps"][-1]
        self.assertEqual(observe["env"], {"SEQUENCE": "${{ needs.prepare.outputs.sequence }}"})
        self.assertIn("scripts/observe_directory_publication.py", observe["run"])
        self.assertIn('--minimum-sequence "${SEQUENCE}"', observe["run"])

    def test_only_publish_reads_secrets_and_each_secret_reaches_one_step(self) -> None:
        self.assertEqual(self.workflow["permissions"], {"contents": "read"})
        self.assertEqual([name for name, job in self.jobs.items() if "environment" in job], ["publish"])
        self.assertEqual(self.jobs["publish"]["environment"], "directory-publication")
        holders = {
            secret: [(name, step.get("name")) for name, job in self.jobs.items() for step in job.get("steps", []) if secret in json.dumps(step)]
            for secret in re.findall(r"\bsecrets\.\w+", self.text)
        }
        token = ("publish", "Acquire dedicated publisher token")
        self.assertEqual(holders, {
            "secrets.DIRECTORY_ED25519_PRIVATE_KEY": [("publish", "Sign the prepared candidate")],
            "secrets.DIRECTORY_PUBLISHER_APP_ID": [token],
            "secrets.DIRECTORY_PUBLISHER_APP_PRIVATE_KEY": [token],
        })
        self.assertEqual({name: job["permissions"] for name, job in self.jobs.items() if "permissions" in job}, {
            "deploy": {"actions": "read", "contents": "read", "deployments": "read", "pages": "write", "id-token": "write"},
            "keepalive": {"actions": "write"},
        })
        for name, job in self.jobs.items():
            for step in job.get("steps", []):
                if step.get("uses", "").startswith("actions/checkout@"):
                    self.assertEqual(step["with"]["persist-credentials"], "false", name)

    def test_the_token_is_minted_after_the_gate_and_used_only_by_the_last_step(self) -> None:
        steps = self.jobs["publish"]["steps"]
        self.assertEqual([step["name"] for step in steps[-5:]], [
            "Sign the prepared candidate", "Assemble the signed and materialized commits",
            "Gate with the released CLI as an unprivileged user", "Acquire dedicated publisher token",
            "Move the ledger, sequence tag and production tag together",
        ])
        self.assertEqual(steps[-2]["with"]["permission-contents"], "write")
        self.assertEqual([step["name"] for step in steps if "steps.publisher" in json.dumps(step)], [steps[-1]["name"]])
        for job in self.jobs.values():
            for step in job.get("steps", []):
                self.assertNotRegex(step.get("run", ""), r"\bgit\b[^\n]* push\b")
        self.assertNotIn("continue-on-error", self.text)

    def test_npm_output_supplies_only_the_site_archive(self) -> None:
        for name, job in self.jobs.items():
            self.assertEqual("pnpm" in json.dumps(job), name == "build_site", name)
        # Everything that names or authenticates the snapshot comes from prepare.
        self.assertEqual(
            set(re.findall(r"needs\.build_site\.\w+(?:\.\w+)?", self.text)), {"needs.build_site.outputs.site_digest"},
        )
        commands = "\n".join(step.get("run", "") for step in self.jobs["publish"]["steps"])
        self.assertIn('merge-base --is-ancestor "${SOURCE_COMMIT}" FETCH_HEAD', commands)

    def test_keepalive_leaves_manually_disabled_workflows_alone(self) -> None:
        command = self.jobs["keepalive"]["steps"][0]["run"]
        self.assertIn('select(.state == "active" or .state == "disabled_inactivity")', command)


if __name__ == "__main__":
    unittest.main()
