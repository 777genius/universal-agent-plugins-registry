#!/usr/bin/env python3
"""Flag a Discovery publication that has stopped running, and any approval blocking it.

This check is read-only. Directory approvals protect signing and publication;
an operator must review any flagged run before changing its state.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from datetime import datetime, timedelta, timezone
from typing import Callable


REPOSITORY = "777genius/universal-agent-plugins-registry"
# Discovery is scheduled every six hours; this is how long it may go without a new publication.
MAXIMUM_AGE = timedelta(hours=108)
def timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include a timezone")
    return parsed


def select_stale_approval(
    runs: list[dict],
    jobs_for_run: Callable[[int], list[dict]],
    *,
    now: datetime,
    generated_at: datetime,
    maximum_age: timedelta = MAXIMUM_AGE,
    approval_grace: timedelta = timedelta(hours=6),
) -> tuple[int, str] | None:
    """Report an old waiting job; never infer that its publication is unsigned."""
    if now - generated_at < maximum_age:
        return None
    candidates = sorted(
        (
            run for run in runs
            if run.get("status") == "waiting" and run.get("head_branch") == "main"
        ),
        key=lambda run: (run["created_at"], run["id"]),
    )
    for run in candidates:
        run_id = run["id"]
        if not isinstance(run_id, int) or isinstance(run_id, bool) or run_id <= 0:
            raise ValueError("invalid Directory run ID")
        waiting = [job for job in jobs_for_run(run_id) if job.get("status") == "waiting"]
        for job in waiting:
            name = job.get("name")
            if not isinstance(name, str) or not name:
                raise ValueError("invalid waiting Directory job name")
            created_at = job.get("created_at")
            if not isinstance(created_at, str) or not created_at:
                raise ValueError(f"waiting Directory job {name!r} has no created_at")
            if now - timestamp(created_at) >= approval_grace:
                return run_id, name
    return None


def gh_value(endpoint: str, *, raw: bool = False) -> object:
    command = ["gh", "api"]
    if raw:
        command += ["-H", "Accept: application/vnd.github.raw+json"]
    result = subprocess.run(command + [endpoint], check=True, capture_output=True, text=True)
    return json.loads(result.stdout)


def gh_json(endpoint: str, *, raw: bool = False) -> dict:
    value = gh_value(endpoint, raw=raw)
    if not isinstance(value, dict):
        raise ValueError(f"GitHub response for {endpoint} was not an object")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=REPOSITORY)
    args = parser.parse_args()
    if args.repo != REPOSITORY or (os.environ.get("GITHUB_REPOSITORY") not in {None, args.repo}):
        raise ValueError("unexpected repository identity")

    base = f"repos/{args.repo}"
    latest = gh_json(f"{base}/contents/discovery/latest.json?ref=directory-publication-ledger", raw=True)
    snapshot_path = latest["snapshot_path"]
    if not isinstance(snapshot_path, str) or not re.fullmatch(r"snapshots/[0-9]{20}\.json", snapshot_path):
        raise ValueError("invalid Discovery snapshot path")
    snapshot = gh_json(f"{base}/contents/discovery/{snapshot_path}?ref=directory-publication-ledger", raw=True)
    now = datetime.now(timezone.utc)
    generated_at = timestamp(snapshot["generated_at"])
    if now - generated_at < MAXIMUM_AGE:
        print(f"Discovery was published at {generated_at.isoformat()}; no recovery needed")
        return 0

    runs = gh_json(f"{base}/actions/workflows/directory-publication.yml/runs?status=waiting&per_page=100")["workflow_runs"]
    if not isinstance(runs, list):
        raise ValueError("Directory workflow runs response is invalid")

    def jobs_for_run(run_id: int) -> list[dict]:
        jobs = gh_json(f"{base}/actions/runs/{run_id}/jobs?per_page=100")["jobs"]
        if not isinstance(jobs, list):
            raise ValueError("Directory jobs response is invalid")
        return jobs

    candidate = select_stale_approval(runs, jobs_for_run, now=now, generated_at=generated_at)
    if candidate is not None:
        run_id, job_name = candidate
        print(
            f"Directory run {run_id} blocks Discovery at waiting job {job_name!r}. "
            f"Review https://github.com/{args.repo}/actions/runs/{run_id}, "
            "then approve or reject the exact pending publication and refresh Discovery."
        )
        return 1
    print(f"No Discovery publication since {generated_at.isoformat()}; no safely identifiable Directory blocker found")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
