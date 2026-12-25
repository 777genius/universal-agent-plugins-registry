#!/usr/bin/env python3
"""Build the exact unsigned Directory snapshot, or report that none is needed.

The site build and every gate can then use the final bytes before any key is
touched. publish_directory.py rejects a signed snapshot that differs from them.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from directory_publication import (
    MAX_CANDIDATE_BYTES, PublicationError, atomic_write, candidate_digest,
    load_feed_trusted_keys, load_ledger_latest, parse_json_bytes, parse_timestamp,
    read_bytes_bounded, require, sha256_digest,
)
from sequence_boundaries import parse_public_sequence
from sign_directory_publication import build_snapshot, validate_bound_candidate

CONTENT_FIELDS = ("products", "distributions", "evidence", "revocations")
# The daily run renews a 30-day snapshot after about 10 days, so a failing
# renewal is retried daily for about 20 days before the snapshot expires.
RENEW_WITHIN = timedelta(days=20)


def content_changed(snapshot: dict, previous: dict) -> bool:
    """Compare what clients consume, not the identity and time of the run."""
    return any(snapshot[field] != previous[field] for field in CONTENT_FIELDS)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--candidate-digest", required=True)
    parser.add_argument("--trusted-keys", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--ledger-seed-commit", required=True)
    parser.add_argument("--ledger-sequence-floor", type=parse_public_sequence, required=True)
    parser.add_argument("--now", required=True)
    parser.add_argument("--force", action="store_true", help="publish even when the current snapshot is still good")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        body = read_bytes_bounded(args.candidate, MAX_CANDIDATE_BYTES)
        require(candidate_digest(body) == args.candidate_digest, "candidate digest mismatch")
        candidate = parse_json_bytes(body, str(args.candidate), max_bytes=MAX_CANDIDATE_BYTES)
        require(isinstance(candidate, dict), "candidate must be an object")
        validate_bound_candidate(candidate)
        loaded = load_ledger_latest(
            args.ledger, load_feed_trusted_keys(args.trusted_keys),
            seed_commit=args.ledger_seed_commit, minimum_sequence=args.ledger_sequence_floor,
            validate_schema=False, require_external_floor=True,
        )
        require(loaded is not None, "publication ledger is not initialized")
        previous, _latest, historical_evidence, publications = loaded  # type: ignore[misc]
        # A rerun of the run that made the current publication has nothing to add.
        publish, renewal = candidate["publication_id"] != previous["publication_id"], False
        if publish:
            now = parse_timestamp(args.now, "now")
            require(candidate["publication_id"] not in publications, "publication ID is already published")
            snapshot = build_snapshot(candidate, previous, historical_evidence, now, validate_schema=True)
            if not args.force and not content_changed(json.loads(snapshot), previous):
                publish = renewal = parse_timestamp(previous["expires_at"], "expires_at") - now < RENEW_WITHIN
        if publish:
            atomic_write(args.output, snapshot)
    except (OSError, PublicationError, KeyError, TypeError, ValueError) as error:
        print(f"directory-snapshot: {error}", file=sys.stderr)
        return 1
    print(f"publish={str(publish).lower()}")
    print(f"sequence={json.loads(snapshot)['sequence'] if publish else previous['sequence']}")
    if publish:
        print(f"renewal={str(renewal).lower()}")
        print(f"snapshot_digest={sha256_digest(snapshot)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
