from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from scripts.recover_discovery_publication import select_stale_approval


NOW = datetime(2026, 9, 29, tzinfo=timezone.utc)


def run(run_id: int, *, event: str = "schedule", attempt: int = 1, status: str = "waiting") -> dict:
    return {
        "id": run_id,
        "status": status,
        "event": event,
        "run_attempt": attempt,
        "head_branch": "main",
        "created_at": (NOW - timedelta(days=1)).isoformat(),
    }


def approval(*, hours_old: int = 7, status: str = "waiting", name: str = "Authenticate staged publication or append a signed sequence") -> list[dict]:
    return [{"name": name, "status": status, "created_at": (NOW - timedelta(hours=hours_old)).isoformat()}]


class DiscoveryPublicationLivenessTests(unittest.TestCase):
    def test_stopped_publication_selects_old_waiting_approval(self) -> None:
        runs = [run(11), run(12), run(13)]
        jobs = {11: approval(hours_old=2), 12: approval(), 13: approval(name="Record the exact tree deployed to production")}
        self.assertEqual(
            select_stale_approval(runs, jobs.__getitem__, now=NOW, generated_at=NOW - timedelta(hours=138)),
            (12, "Authenticate staged publication or append a signed sequence"),
        )

    def test_recent_publication_never_inspects_workflow_jobs(self) -> None:
        def unexpected_jobs(_run_id: int) -> list[dict]:
            self.fail("jobs should not be fetched while Discovery is still being published")

        self.assertIsNone(
            select_stale_approval([run(12)], unexpected_jobs, now=NOW, generated_at=NOW - timedelta(hours=107)),
        )

    def test_manual_signed_resume_and_later_approval_are_reported_without_mutation(self) -> None:
        for candidate in (run(12, event="workflow_dispatch"), run(12, attempt=2)):
            with self.subTest(candidate=candidate):
                self.assertEqual(
                    select_stale_approval([candidate], lambda _: approval(name="Record the exact tree deployed to production"), now=NOW, generated_at=NOW - timedelta(days=7)),
                    (12, "Record the exact tree deployed to production"),
                )
        self.assertIsNone(
            select_stale_approval([run(12)], lambda _: approval(status="completed"), now=NOW, generated_at=NOW - timedelta(days=7)),
        )

    def test_grace_starts_when_job_waits_not_when_workflow_was_created(self) -> None:
        self.assertIsNone(
            select_stale_approval([run(12)], lambda _: approval(hours_old=1), now=NOW, generated_at=NOW - timedelta(days=7)),
        )

    def test_missing_wait_timestamp_fails_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "has no created_at"):
            select_stale_approval(
                [run(12)],
                lambda _: [{"name": "Record the exact tree deployed to production", "status": "waiting"}],
                now=NOW,
                generated_at=NOW - timedelta(days=7),
            )

    def test_ci_is_read_only_and_outside_shared_publication_lock(self) -> None:
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/discovery-publication-liveness.yml").read_text()
        self.assertNotIn("pull_request:", workflow)
        self.assertNotIn("actions: write", workflow)
        self.assertNotIn("directory-publication-schema-1", workflow)
        self.assertIn("actions: read", workflow)


if __name__ == "__main__":
    unittest.main()
