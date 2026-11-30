#!/usr/bin/env python3
"""Two upstream native projections on the latest pinned published CLI.

Credential-free direct-source --no-save evidence only. No signed grant, saved
Directory lifecycle, OAuth, or MCP tool execution is claimed.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from pi_catalog_inventory_e2e import active_sources, require, require_exact_checkout, seed_verified_cli_cache
from pi_catalog_materialization_e2e import (
    PLATFORMS, SCOPES, case_tuple, github_run_identity, real_pinned_lifecycle, source_identity,
)
from pi_direct_source_e2e import run_case

CLI_VERSION = "0.1.116"
PI_VERSION = "1.5.0"
KIND = "pi-upstream-published-native-review-only"
# Immutable production Directory sequence-49 source tuples.
PINS = {
    "github/github": (
        "github:github/github-mcp-server@59847fb6204b276dcdbe10eaf14ebe3a73176948//agent-plugin",
        "sha256:4500bfe9a78f736c0300fde137595bc47d16582b12727aef062eb0f2b86735f1",
        "sha256:277d1d6ac82febff8dcb43808f158308f04f57eb03f9621163bd0d1941d8e7a0",
    ),
    "upstash/context7": (
        "github:upstash/context7@769c6cd22c3d95462d1f55d789e9532cabefa5a9//plugins/agent-plugins/context7",
        "sha256:d01781acd899aefa9445a290cf43a481230321934d62f9c8a2aab06a89718236",
        "sha256:08eed3b67f2e71a11b68baa594380c2f69ec1bc97584d701deaf7942ac34c0d8",
    ),
}
NON_CLAIMS = {
    "signed_grant_tested": False, "saved_dependency_eligibility_tested": False,
    "runtime_claims": False, "account_oauth_qualified": False,
}


def upstream_sources(head: str) -> list[dict]:
    sources = [item for item in active_sources(head) if item["distribution"] in PINS]
    require(len(sources) == len(PINS) and {item["distribution"] for item in sources} == set(PINS),
            "expected exactly two upstream active releases")
    for item in sources:
        require(item["distribution_status"] == "active" and item["release_sequence"] == 1
                and (item["source"], item["manifest_digest"], item["tree_digest"]) == PINS[item["distribution"]],
                "upstream source differs from frozen production identity")
    return sources


def metadata(head: str, platform: str, run: tuple[int, int]) -> dict:
    return {
        "schema_version": 1, "kind": KIND, "source_head": head,
        "github_run_id": run[0], "github_run_attempt": run[1],
        "runner_os": PLATFORMS[platform], "published_cli": CLI_VERSION, "native_pi": PI_VERSION,
        **NON_CLAIMS,
    }


def verify_report(report: dict, sources: list[dict], head: str,
                  platform: str, run: tuple[int, int]) -> None:
    require(isinstance(report, dict) and all(
        type(report.get(key)) is type(value) and report.get(key) == value
        for key, value in metadata(head, platform, run).items()), "wrong upstream report provenance")
    cases = report.get("results")
    expected = {(item["distribution"], scope): item for item in sources for scope in SCOPES}
    require(isinstance(cases, list) and len(cases) == len(expected), "missing upstream cases")
    for case in cases:
        require(isinstance(case, dict), "invalid upstream case")
        key = (case.get("distribution"), case.get("scope"))
        require(key in expected, "duplicate or foreign upstream case")
        item = expected.pop(key)
        require(all(case.get(field) == value for field, value in source_identity(item).items())
                and type(case.get("release_sequence")) is int
                and case.get("status") == "passed"
                and case.get("verification") == "native-files-and-receipt-only"
                and case.get("runtime_claims") is False
                and case.get("account_oauth_qualified") is False
                and real_pinned_lifecycle(case.get("operations"), case.get("verified_public_installation"),
                                          item, key[1]), "upstream native lifecycle or identity incomplete")
    require(not expected, "missing upstream cases")


def verify_all(paths: list[Path], sources: list[dict], head: str, run: tuple[int, int]) -> None:
    require(len(paths) == len(PLATFORMS), "require three original platform reports")
    remaining = dict(PLATFORMS)
    for path in paths:
        report = json.loads(path.read_text(encoding="utf-8"))
        require(isinstance(report, dict), "invalid upstream artifact")
        platform = next((name for name, runner in remaining.items()
                         if runner == report.get("runner_os")), None)
        require(platform is not None, "duplicate or unknown platform")
        verify_report(report, sources, head, platform, run)
        remaining.pop(platform)
    require(not remaining, "missing upstream platform evidence")
    print("12/12 exact-source direct native lifecycles (NOT signed saved or OAuth/MCP runtime)")


def run_platform(args: argparse.Namespace, sources: list[dict], run: tuple[int, int]) -> None:
    require(os.environ.get("RUNNER_TEMP") and os.environ.get("RUNNER_OS") == PLATFORMS[args.platform],
            "require disposable matching GitHub runner")
    cli, pi = shutil.which("agentplugins"), shutil.which("pi")
    require(cli is not None and pi is not None, "missing published CLI or Pi")
    cli, pi = str(Path(cli).resolve(strict=True)), str(Path(pi).resolve(strict=True))
    for binary, verb, expected in ((cli, "version", f"agentplugins {CLI_VERSION}"),
                                   (pi, "--version", PI_VERSION)):
        result = subprocess.run([binary, verb], capture_output=True, text=True, timeout=180, check=True)
        require(result.stdout.strip() == expected, "unexpected executable version")
    require(not args.report.exists(), "refusing to overwrite upstream report")
    report = {**metadata(args.source_head, args.platform, run), "results": []}
    with tempfile.TemporaryDirectory(prefix="pi-upstream-published-", dir=os.environ["RUNNER_TEMP"]) as temporary:
        scratch = Path(temporary)
        seed = seed_verified_cli_cache(cli, scratch, expected_version=CLI_VERSION)
        for index, item in enumerate(sources):
            for scope in SCOPES:
                outcome = run_case(cli, args.source_head, scratch, case_tuple(item, index), scope, seed)
                report["results"].append({**source_identity(item), **outcome})
                args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
                print(f"{item['distribution']}/{scope}: {outcome['status']}", flush=True)
    verify_report(report, sources, args.source_head, args.platform, run)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-head", required=True)
    parser.add_argument("--platform", choices=tuple(PLATFORMS))
    parser.add_argument("--report", type=Path)
    parser.add_argument("--verify-report", type=Path, action="append")
    args = parser.parse_args()
    require_exact_checkout(args.source_head)
    run = github_run_identity()
    sources = upstream_sources(args.source_head)
    if args.verify_report:
        require(args.report is None and args.platform is None, "verification must not install")
        verify_all(args.verify_report, sources, args.source_head, run)
    else:
        require(args.platform is not None and args.report is not None, "platform and report required")
        run_platform(args, sources, run)


if __name__ == "__main__":
    main()
