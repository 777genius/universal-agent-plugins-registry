"""Offline oracle regression tests; not actual installation evidence."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

from tests.test_pi_catalog_materialization import HEAD, RUN_ID, RUN_ATTEMPT, fixture
from pi_upstream_published_e2e import (
    HOOK, metadata, upstream_sources, verify_report, verify_project_scope,
    trust_tree_digest, trust_value_digest,
)
from pi_catalog_inventory_e2e import native_files
from pi_catalog_materialization_e2e import SHARDS


class PiUpstreamPublishedContracts(unittest.TestCase):
    def test_exact_cases_and_negative_provenance(self):
        sources = upstream_sources(HEAD)
        platform, run = "ubuntu-24.04", (RUN_ID, RUN_ATTEMPT)
        cases = [case for shard in range(SHARDS)
                 for case in fixture(sources, platform, shard)["results"]]
        for case in cases:
            case["project_trust_lifecycle"] = case["scope"] == "project"
        valid = {**metadata(HEAD, platform, run), "results": cases}
        verify_report(valid, sources, HEAD, platform, run)
        for key, value in (("published_cli", "0.1.102"), ("native_pi", "1.4.0"),
                           ("github_run_id", RUN_ID + 1), ("github_run_attempt", RUN_ATTEMPT - 1),
                           ("runner_os", "Windows"), ("signed_grant_tested", True)):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                verify_report({**valid, key: value}, sources, HEAD, platform, run)
        for key, value in (("status", "skipped"), ("tree_digest", "sha256:" + "0" * 64),
                           ("account_oauth_qualified", True),
                           ("project_trust_lifecycle", not cases[0]["project_trust_lifecycle"])):
            bad = copy.deepcopy(valid)
            bad["results"][0][key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                verify_report(bad, sources, HEAD, platform, run)
        for invalid in (cases[:-1], cases[:-1] + [cases[0]]):
            with self.assertRaises(RuntimeError):
                verify_report({**valid, "results": invalid}, sources, HEAD, platform, run)


    def test_project_trust_is_exact_and_revoked_without_ignoring_user_mutations(self):
        with tempfile.TemporaryDirectory() as directory:
            root, project = Path(directory) / "user", Path(directory) / "project"
            root.mkdir()
            (root / "neighbor").write_bytes(b"keep")
            baseline = native_files(root)
            package = project / ".pi/extensions/owned"
            package.mkdir(parents=True)
            (package / "plugin.json").write_bytes(b"package")
            servers = {"foreign-neighbor": {"command": "node"}, "owned": {"url": "https://example.test"}}
            (project / ".pi/mcp.json").write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
            hook = root / HOOK
            hook.mkdir(parents=True)
            entry, record = hook / "index.ts", hook / "projects.json"
            expected = b"offline exact hook fixture"
            entry.write_bytes(expected)
            document = {"schema_version": 1, "projects": {str(project.resolve()): {
                "owned": {"extensions": {"owned": trust_tree_digest(package)}, "skills": {},
                          "mcp_servers": {"owned": trust_value_digest(servers["owned"])}}
            }}}
            def write():
                record.write_text(json.dumps(document), encoding="utf-8")
            def check(removed=False):
                verify_project_scope(root, project, True, baseline, removed, hook_bytes=expected)
            write()
            check()
            (root / "trust.json").write_text("{}", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                check()
            (root / "trust.json").unlink()
            entry.write_bytes(b"foreign")
            with self.assertRaises(RuntimeError):
                check()
            entry.write_bytes(expected)
            document["projects"]["foreign"] = document["projects"][str(project.resolve())]
            write()
            with self.assertRaises(RuntimeError):
                check()
            del document["projects"]["foreign"]
            write()
            (package / "plugin.json").write_bytes(b"changed")
            with self.assertRaises(RuntimeError):
                check()
            (package / "plugin.json").write_bytes(b"package")
            check()
            with self.assertRaises(RuntimeError):
                check(removed=True)
            entry.unlink()
            record.unlink()
            (hook / "index.ts.agentplugins.lock").write_bytes(b"")
            check(removed=True)
            (hook / "index.ts.agentplugins.lock").write_bytes(b"unexpected")
            with self.assertRaises(RuntimeError):
                check(removed=True)
