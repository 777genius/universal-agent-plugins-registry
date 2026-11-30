"""Offline oracle regression tests; not actual installation evidence."""
import copy
import unittest

from tests.test_pi_catalog_materialization import HEAD, RUN_ID, RUN_ATTEMPT, fixture
from pi_upstream_published_e2e import metadata, upstream_sources, verify_report
from pi_catalog_materialization_e2e import SHARDS


class PiUpstreamPublishedContracts(unittest.TestCase):
    def test_exact_cases_and_negative_provenance(self):
        sources = upstream_sources(HEAD)
        platform, run = "ubuntu-24.04", (RUN_ID, RUN_ATTEMPT)
        cases = [case for shard in range(SHARDS)
                 for case in fixture(sources, platform, shard)["results"]]
        valid = {**metadata(HEAD, platform, run), "results": cases}
        verify_report(valid, sources, HEAD, platform, run)
        for key, value in (("published_cli", "0.1.102"), ("native_pi", "1.4.0"),
                           ("github_run_id", RUN_ID + 1), ("github_run_attempt", RUN_ATTEMPT - 1),
                           ("runner_os", "Windows"), ("signed_grant_tested", True)):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                verify_report({**valid, key: value}, sources, HEAD, platform, run)
        for key, value in (("status", "skipped"), ("tree_digest", "sha256:" + "0" * 64),
                           ("account_oauth_qualified", True)):
            bad = copy.deepcopy(valid)
            bad["results"][0][key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                verify_report(bad, sources, HEAD, platform, run)
        for invalid in (cases[:-1], cases[:-1] + [cases[0]]):
            with self.assertRaises(RuntimeError):
                verify_report({**valid, "results": invalid}, sources, HEAD, platform, run)
