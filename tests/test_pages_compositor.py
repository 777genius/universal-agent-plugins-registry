from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import directory_publication_cas as cas
import pages_compositor as pages

GIT = "/usr/bin/git"
REPOSITORY = "777genius/universal-agent-plugins-registry"


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        [GIT, "-C", str(repo), *args], check=True, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ).stdout.strip()


class PagesCompositorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.remote = root / "remote.git"
        self.repo = root / "publisher"
        self.contract = root / "production-marker.json"
        git(root, "init", "--bare", "-q", str(self.remote))
        git(root, "init", "-q", str(self.repo))
        git(self.repo, "config", "user.name", "iliya")
        git(self.repo, "config", "user.email", "iliyazelenkog@gmail.com")
        (self.repo / "source.txt").write_text("source\n")
        git(self.repo, "add", "source.txt")
        git(self.repo, "commit", "-qm", "source")
        self.source = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "remote", "add", "origin", str(self.remote))
        git(self.repo, "push", "-q", "origin", f"{self.source}:refs/heads/main")
        signed, site = self.directory_pair(self.source, 1)
        self.bootstrap = site
        self.signed_bootstrap = signed
        git(self.repo, "push", "-q", "origin", f"{site}:{pages.LEDGER_REF}")
        git(self.repo, "push", "-q", "origin", f"{signed}:refs/tags/directory-publication-schema-1-sequence-{1:020d}")
        git(self.repo, "push", "-q", "origin", f"{site}:{pages.PRODUCTION_REF}")
        self.contract.write_text(json.dumps({
            "marker_ref": pages.PRODUCTION_REF,
            "bootstrap_materialized_commit": site,
            "bootstrap_sequence": 1,
            "sequence_tag_prefix": "refs/tags/directory-publication-schema-1-sequence-",
        }))

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def directory_pair(self, parent: str, sequence: int) -> tuple[str, str]:
        git(self.repo, "checkout", "-q", "--detach", parent)
        stem = f"{sequence:020d}"
        for path, value in (
            ("registry/schemas/1/latest.json", {"sequence": sequence}),
            (f"registry/schemas/1/snapshots/{stem}.json", {"sequence": sequence, "publication_id": f"run-{sequence}"}),
            (f"registry/schemas/1/snapshots/{stem}.envelope.json", {"sequence": sequence}),
        ):
            target = self.repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps(value, sort_keys=True) + "\n")
            git(self.repo, "add", path)
        if sequence == 1:
            (self.repo / "registry/schemas/1/ledger-contract.json").write_text("{}\n")
            git(self.repo, "add", "registry/schemas/1/ledger-contract.json")
        git(self.repo, "commit", "-qm", "chore(directory): publish signed snapshot")
        signed = git(self.repo, "rev-parse", "HEAD")
        (self.repo / "index.html").write_text(f"site {sequence}\n")
        git(self.repo, "add", "index.html")
        git(self.repo, "commit", "-qm", "chore(directory): materialize signed production site")
        return signed, git(self.repo, "rev-parse", "HEAD")

    def add_intent(self, parent: str, sequence: int) -> tuple[str, str]:
        signed, site = self.directory_pair(parent, sequence)
        git(self.repo, "push", "-q", "origin", f"{site}:{pages.LEDGER_REF}")
        git(self.repo, "push", "-q", "origin", f"{signed}:refs/tags/directory-publication-schema-1-sequence-{sequence:020d}")
        snapshot = git(self.repo, "show", f"{signed}:registry/schemas/1/snapshots/{sequence:020d}.json") + "\n"
        digest = "sha256:" + hashlib.sha256(snapshot.encode()).hexdigest()
        cas.publish_promotion_intent(
            self.repo, "origin", materialized=site, signed=signed, sequence=sequence,
            publication_id=f"run-{sequence}", snapshot_digest=digest,
            readiness_digest="sha256:" + f"{sequence}" * 64,
        )
        return signed, site

    def feed_append(self, parent: str, sequence: int) -> str:
        git(self.repo, "checkout", "-q", "--detach", parent)
        stem = f"{sequence:020d}"
        for path in ("discovery/latest.json", f"discovery/search/{stem}.json",
                     f"discovery/snapshots/{stem}.json", f"discovery/snapshots/{stem}.envelope.json"):
            target = self.repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps({"sequence": sequence}) + "\n")
            git(self.repo, "add", path)
        git(self.repo, "commit", "-qm", f"chore(discovery): publish sequence {sequence}")
        commit = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "push", "-q", "origin", f"{commit}:{pages.LEDGER_REF}")
        git(self.repo, "push", "-q", "origin", f"{commit}:refs/tags/discovery-index-sequence-{sequence:020d}")
        return commit

    def test_deployed_feed_keeps_newest_sequences_and_ledger_keeps_all(self) -> None:
        source, target = Path(self.temporary.name) / "ledger-feed", Path(self.temporary.name) / "pages-feed"
        for sequence in range(1, 14):
            stem = f"{sequence:020d}"
            for name in (f"snapshots/{stem}.json", f"snapshots/{stem}.envelope.json", f"search/{stem}.json"):
                (source / name).parent.mkdir(parents=True, exist_ok=True)
                (source / name).write_text(name)

        def point_latest_at(sequence: int) -> None:
            stem = f"{sequence:020d}"
            (source / "latest.json").write_text(json.dumps({
                "sequence": sequence, "snapshot_path": f"snapshots/{stem}.json",
                "envelope_path": f"snapshots/{stem}.envelope.json", "search_path": f"search/{stem}.json",
            }))

        (target / "snapshots").mkdir(parents=True)
        (target / "snapshots/stale.json").write_text("stale")
        point_latest_at(13)
        # Same size and mtime must not keep an outdated deployed pointer.
        latest = (source / "latest.json").read_bytes()
        (target / "latest.json").write_bytes(latest.replace(b"13", b"12"))
        for root in (source, target):
            os.utime(root / "latest.json", (1_700_000_000, 1_700_000_000))
        before = {path for path in source.rglob("*") if path.is_file()}
        pages.copy_recent_feed(source, target)
        deployed = {path.relative_to(target) for path in target.rglob("*") if path.is_file()}
        self.assertEqual(deployed, {Path("latest.json")} | {
            Path(name) for sequence in range(4, 14) for name in (
                f"snapshots/{sequence:020d}.json", f"snapshots/{sequence:020d}.envelope.json",
                f"search/{sequence:020d}.json")
        })
        for path in deployed:
            self.assertEqual((target / path).read_bytes(), (source / path).read_bytes())
        self.assertEqual({path for path in source.rglob("*") if path.is_file()}, before)
        point_latest_at(3)
        with self.assertRaisesRegex(cas.CasError, "outside the deployed sequences"):
            pages.copy_recent_feed(source, target)

    def test_queued_compositor_reselects_latest_intent_and_feed_after_lock(self) -> None:
        original = pages.select_composition(self.repo, "origin", self.contract)
        _signed, approved = self.add_intent(self.bootstrap, 2)
        first_feed = self.feed_append(approved, 1)
        selected = pages.select_composition(self.repo, "origin", self.contract)
        self.assertEqual(selected.directory_commit, approved)
        self.assertEqual(selected.ledger_head, first_feed)
        with self.assertRaisesRegex(cas.CasError, "stale"):
            pages.require_current_composition(self.repo, "origin", self.contract, original)
        second_feed = self.feed_append(first_feed, 2)
        with self.assertRaisesRegex(cas.CasError, "stale"):
            pages.require_current_composition(self.repo, "origin", self.contract, selected)
        self.assertEqual(pages.select_composition(self.repo, "origin", self.contract).ledger_head, second_feed)

    def test_older_intents_remain_valid_after_production_marker_catches_up(self) -> None:
        _signed_two, site_two = self.add_intent(self.bootstrap, 2)
        _signed_three, site_three = self.add_intent(site_two, 3)
        git(self.repo, "push", "-q", "--force", "origin", f"{site_three}:{pages.PRODUCTION_REF}")
        selected = pages.select_composition(self.repo, "origin", self.contract)
        self.assertEqual(selected.directory_commit, site_three)
        self.assertEqual(selected.production_marker, site_three)
        self.assertIsNone(selected.intent_ref)

    def test_publication_without_an_intent_is_selected_by_its_production_marker(self) -> None:
        """publish_directory.py moves ledger, sequence tag and marker, and writes no intent."""
        _signed_two, site_two = self.add_intent(self.bootstrap, 2)
        signed, site = self.directory_pair(self.feed_append(site_two, 1), 3)
        git(self.repo, "push", "-q", "--atomic", "--force", "origin", f"{site}:{pages.LEDGER_REF}",
            f"{signed}:refs/tags/directory-publication-schema-1-sequence-{3:020d}", f"{site}:{pages.PRODUCTION_REF}")
        head = self.feed_append(site, 2)
        selected = pages.select_composition(self.repo, "origin", self.contract)
        self.assertEqual((selected.ledger_head, selected.sequence, selected.intent_ref), (head, 3, None))
        # Equal commits also skip the compositor's own marker job.
        self.assertEqual((selected.directory_commit, selected.production_marker), (site, site))

    def test_older_intent_created_after_newer_never_supersedes_it(self) -> None:
        signed_two, site_two = self.directory_pair(self.bootstrap, 2)
        signed_three, site_three = self.directory_pair(site_two, 3)
        git(self.repo, "push", "-q", "origin", f"{site_three}:{pages.LEDGER_REF}")
        for sequence, signed in ((2, signed_two), (3, signed_three)):
            git(self.repo, "push", "-q", "origin", f"{signed}:refs/tags/directory-publication-schema-1-sequence-{sequence:020d}")
        for sequence, signed, site in ((3, signed_three, site_three), (2, signed_two, site_two)):
            snapshot = git(self.repo, "show", f"{signed}:registry/schemas/1/snapshots/{sequence:020d}.json") + "\n"
            cas.publish_promotion_intent(
                self.repo, "origin", materialized=site, signed=signed, sequence=sequence,
                publication_id=f"run-{sequence}",
                snapshot_digest="sha256:" + hashlib.sha256(snapshot.encode()).hexdigest(),
                readiness_digest="sha256:" + f"{sequence}" * 64,
            )
        selected = pages.select_composition(self.repo, "origin", self.contract)
        self.assertEqual(selected.directory_commit, site_three)
        self.assertEqual(selected.intent_ref, cas.promotion_intent_ref(3))

    def test_cancelled_directory_caller_after_intent_can_catch_up_marker(self) -> None:
        _signed, approved = self.add_intent(self.bootstrap, 2)
        self.assertEqual(git(self.repo, "ls-remote", "--refs", "origin", pages.PRODUCTION_REF).split()[0],
                         self.bootstrap)
        scheduled = pages.select_composition(self.repo, "origin", self.contract)
        self.assertEqual(scheduled.directory_commit, approved)
        self.assertEqual(scheduled.production_marker, self.bootstrap)
        self.assertEqual(cas.production_transition(
            self.repo, "origin", production_new=scheduled.directory_commit,
            production_tag=pages.PRODUCTION_REF,
        ), "published")
        self.assertEqual(pages.select_composition(self.repo, "origin", self.contract).production_marker,
                         approved)


class PagesIntentPolicyTests(unittest.TestCase):
    def test_missing_disabled_or_mismatched_intent_ruleset_fails_closed(self) -> None:
        names = (pages.INTENT_CREATION_RULESET, pages.INTENT_IMMUTABLE_RULESET)
        details = {
            1: {"id": 1, "name": names[0], "source_type": "Repository", "source": REPOSITORY,
                "target": "tag", "enforcement": "active",
                "conditions": {"ref_name": {"include": [f"{cas.PROMOTION_INTENT_PREFIX}*"], "exclude": []}},
                "rules": [{"type": "creation"}],
                "bypass_actors": [{"actor_id": 4684827, "actor_type": "Integration", "bypass_mode": "always"}]},
            2: {"id": 2, "name": names[1], "source_type": "Repository", "source": REPOSITORY,
                "target": "tag", "enforcement": "active",
                "conditions": {"ref_name": {"include": [f"{cas.PROMOTION_INTENT_PREFIX}*"], "exclude": []}},
                "rules": [{"type": "update"}, {"type": "deletion"}], "bypass_actors": []},
        }
        summaries = [{"id": 1, "name": names[0]}, {"id": 2, "name": names[1]}]

        def fetch(path: str, _token: str) -> object:
            if path.endswith("includes_parents=false"):
                return summaries
            return details[int(path.rsplit("/", 1)[1])]

        pages.require_protected_intent_policy(REPOSITORY, "fake", fetch=fetch)
        summaries.pop()
        with self.assertRaisesRegex(cas.CasError, "missing"):
            pages.require_protected_intent_policy(REPOSITORY, "fake", fetch=fetch)
        summaries.append({"id": 2, "name": names[1]})
        details[2]["enforcement"] = "disabled"
        with self.assertRaisesRegex(cas.CasError, "does not enforce"):
            pages.require_protected_intent_policy(REPOSITORY, "fake", fetch=fetch)
        details[2]["enforcement"] = "active"
        del details[1]["bypass_actors"]
        del details[2]["bypass_actors"]
        pages.require_protected_intent_policy(REPOSITORY, "fake", fetch=fetch)
        details[1]["bypass_actors"] = []
        with self.assertRaisesRegex(cas.CasError, "bypass policy differs"):
            pages.require_protected_intent_policy(REPOSITORY, "fake", fetch=fetch)


if __name__ == "__main__":
    unittest.main()
