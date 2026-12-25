#!/usr/bin/env python3
"""Build the exact unsigned Directory snapshot that the signer will sign.

The site build and every gate can then use the final bytes before any key is
touched. Until the publication cutover the signer keeps its own copy of this
construction; publish_directory.py rejects any difference between the two.
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from directory_publication import (
    MAX_CANDIDATE_BYTES, MAX_SNAPSHOT_BYTES, PublicationError, atomic_write, candidate_digest,
    canonical_json, format_timestamp, load_feed_trusted_keys, load_ledger_latest,
    parse_json_bytes, parse_timestamp, read_bytes_bounded, require, sha256_digest,
    validate_snapshot_semantics,
)
from sequence_boundaries import next_public_sequence, parse_public_sequence
from sign_directory_publication import (
    assign_release_publication_times, snapshot_evidence_for_sequence, validate_bound_candidate,
)


def build_snapshot(
    candidate: dict[str, object], previous: dict[str, object],
    historical_evidence: dict[str, dict[str, object]], now: datetime,
    *, validate_schema: bool = True,
) -> bytes:
    """Return the canonical bytes of the successor of the current publication."""
    sequence = next_public_sequence(previous["sequence"])  # type: ignore[arg-type]
    distributions = assign_release_publication_times(
        candidate["distributions"], previous, format_timestamp(now),  # type: ignore[arg-type]
    )
    snapshot = {
        "snapshot_schema_version": candidate["snapshot_schema_version"],
        "sequence": sequence,
        "publication_id": candidate["publication_id"],
        "source_commit": candidate["source_commit"],
        "generated_at": format_timestamp(now),
        "expires_at": format_timestamp(now + timedelta(days=candidate["lifetime_days"])),  # type: ignore[arg-type]
        "products": candidate["products"],
        "distributions": distributions,
        "evidence": snapshot_evidence_for_sequence(
            candidate["evidence"], distributions, sequence,  # type: ignore[arg-type]
        ),
        "revocations": candidate["revocations"],
    }
    validate_snapshot_semantics(snapshot, previous, historical_evidence, validate_schema=validate_schema)
    body = canonical_json(snapshot)
    require(len(body) <= MAX_SNAPSHOT_BYTES, "generated snapshot exceeds response size contract")
    return body


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--candidate-digest", required=True)
    parser.add_argument("--trusted-keys", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--ledger-seed-commit", required=True)
    parser.add_argument("--ledger-sequence-floor", type=parse_public_sequence, required=True)
    parser.add_argument("--now", required=True)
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
        require(candidate["publication_id"] not in publications, "publication ID is already published")
        snapshot = build_snapshot(candidate, previous, historical_evidence, parse_timestamp(args.now, "now"))
        atomic_write(args.output, snapshot)
    except (OSError, PublicationError, KeyError, TypeError, ValueError) as error:
        print(f"directory-snapshot: {error}", file=sys.stderr)
        return 1
    print(sha256_digest(snapshot))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
