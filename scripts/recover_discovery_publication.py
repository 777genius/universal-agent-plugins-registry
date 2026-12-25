#!/usr/bin/env python3
"""Flag a Discovery publication that has stopped running. This check is read-only."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from datetime import datetime, timedelta, timezone


REPOSITORY = "777genius/universal-agent-plugins-registry"
# Discovery is scheduled every six hours; this is how long it may go without a new publication.
MAXIMUM_AGE = timedelta(hours=108)


def timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include a timezone")
    return parsed


def ledger_json(repository: str, path: str) -> dict:
    result = subprocess.run([
        "gh", "api", "-H", "Accept: application/vnd.github.raw+json",
        f"repos/{repository}/contents/discovery/{path}?ref=directory-publication-ledger",
    ], check=True, capture_output=True, text=True)
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise ValueError(f"Discovery {path} was not an object")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=REPOSITORY)
    args = parser.parse_args()
    if args.repo != REPOSITORY or (os.environ.get("GITHUB_REPOSITORY") not in {None, args.repo}):
        raise ValueError("unexpected repository identity")

    snapshot_path = ledger_json(args.repo, "latest.json")["snapshot_path"]
    if not isinstance(snapshot_path, str) or not re.fullmatch(r"snapshots/[0-9]{20}\.json", snapshot_path):
        raise ValueError("invalid Discovery snapshot path")
    generated_at = timestamp(ledger_json(args.repo, snapshot_path)["generated_at"])
    if datetime.now(timezone.utc) - generated_at < MAXIMUM_AGE:
        print(f"Discovery was published at {generated_at.isoformat()}")
        return 0
    print(f"No Discovery publication since {generated_at.isoformat()}; check the Signed Discovery Index runs")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
