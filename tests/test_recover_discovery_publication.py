from __future__ import annotations

import io
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from scripts import recover_discovery_publication as liveness


class DiscoveryPublicationLivenessTests(unittest.TestCase):
    def test_only_a_publication_older_than_the_limit_fails(self) -> None:
        for hours, expected in ((107, 0), (109, 1)):
            generated_at = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
            responses = [{"snapshot_path": f"snapshots/{1:020d}.json"}, {"generated_at": generated_at}]
            with self.subTest(hours=hours), mock.patch.object(
                liveness, "ledger_json", side_effect=responses,
            ), mock.patch("sys.argv", ["liveness"]), mock.patch.dict(
                "os.environ", {"GITHUB_REPOSITORY": liveness.REPOSITORY},
            ), redirect_stdout(io.StringIO()):
                self.assertEqual(liveness.main(), expected)

    def test_ci_is_read_only_and_outside_shared_publication_lock(self) -> None:
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/discovery-publication-liveness.yml").read_text()
        self.assertNotIn("pull_request:", workflow)
        self.assertNotIn(": write", workflow)
        self.assertNotIn("directory-publication-schema-1", workflow)


if __name__ == "__main__":
    unittest.main()
