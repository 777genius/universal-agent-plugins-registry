# Directory v1: one wire protocol, one existing signed Directory

Owner clarification, 2026-11-15: preserve one existing signed Directory and
signer. The old CLI 0.1.89 reader is no longer a compatibility requirement;
client IDs from the digest-pinned released CLI contract may therefore be
represented in this feed. Adding an ID does not create a package grant or authorize unreviewed dependency
closures. Retain signature, immutable source, expiry, revocation, monotonic
ledger, protected publication and actual client qualification checks. A
publication containing Pi can be rejected by old readers and must be preceded
by verified supported-CLI and website readiness. Previously signed snapshots
remain immutable. A separate modern signer is not required for this rollout.

**Current interpretation (2026-12-01):** The November 15–16 single-feed owner
clarification supersedes the earlier separate-modern-feed proposal below. Pi
is already represented in the existing signed schema-1 catalog (snapshot 49).
No second Directory, signer or Project grant is required. Keep the existing
per-target upstream evidence requirement and community fallback. Direct-source
installation and native lifecycle are separate from saved signed eligibility;
see [#479](https://github.com/777genius/universal-agent-plugins-registry/issues/479)
for exact remaining qualification, including the two upstream distributions.
This clarification authorizes no signing, publication, trust-policy changes,
or reduction of the original saved lifecycle acceptance gates.

Owner decisions: 2026-11-06 (original legacy-only publication) and
2026-11-10 (narrow modern-client-only exception). A design decision is
**not** permission to sign or publish an unqualified release.

## Currently published: single v1

The existing Ed25519-signed Directory at `registry/schemas/1/` remains
the **only active production Directory feed** for supported clients. Its immutable snapshots, trust key, publication
ledger/sequence, protected promotion, revocations, expiry, rollback floor
and historical installation state must remain valid and unmodified.

**Pi is derived, not authored (owner decision 2026-11-16).** Publication
adds a managed user-scope Pi target, from the pinned client capabilities,
to every active release of an active non-upstream distribution whose
components Pi supports; it reuses the policy's authentication and raises the
installer floor to 0.1.102. No per-package Pi evidence is required; the
installer checks each package. Upstream defaults keep per-target evidence,
so Pi resolves to their community fallback. Pi gates below do not apply here.

## Historical proposal: separate modern v1 (superseded)

The proposal below records the November 10 design history, not an active
implementation or publication instruction. Do not create a second feed or
signer based on it.

The 2026-11-10 owner clarification supersedes the 2026-11-06 blanket
ban on a second feed, **only for a separate modern-client signed v1
lineage**. Both feeds retain the same audited `schema_version: 1` wire
contract and Ed25519 message/signature format. There is no Directory v2,
second installer engine or feature flag.

The modern feed must have its own explicitly trusted HTTPS origin,
reviewed public key and signed bootstrap, protected editor-controlled
signer and publication ledger, monotonic sequence/CAS and rollback
floor, revocation chain, cache namespace and feed identity. Never
configure a modern feed by pointing a legacy key, ledger, `latest.json`,
cache or production workflow at another URL. Old signatures must not
authenticate modern data, and modern signatures must not authenticate
legacy data. Tests must reject wrong-key, cross-feed, replay, rollback,
equivocation and tampering, including via restored caches and saved
dependency locks.

The existing schema-1 client policy has signed `scopes: ["user"]`.
Native **project** placement is a separate capability/authorization
decision of the installer; do not invent a signed Project scope that
the v1 reader rejects.

## Acceptance gates (historical wording retained)

The original source, lifecycle, dependency, trust and publication evidence
requirements remain tracked in #479; separate-modern-feed-specific steps 4–5
below are historical, not instructions to create another feed. Do not count
community direct-source or synthetic saved tests as signed production PASS.

1. Review exact immutable package sources, compatible mandatory Skills
   and MCP transports, and client-specific authentication. Preserve
   source, license and application-auth policy; unknown auth cannot be
   relabeled `not_required`.
2. Prove **72/72 real saved dependency eligibility** for all 36 active
   releases × user/project on Linux/macOS/Windows, including Marketing
   Kit → signed HubSpot CRM. Keep two suspended scope cases excluded,
   not passed. Direct `--no-save` and `--dry-run` are not substitutes
   for a managed signed dependency installation.
3. Validate positive Pi materialization evidence independently from
   source planning; fail closed for absent reviews, stale source HEADs,
   unresolved dependencies, incorrect receipts or unsupported clients.
4. Qualify a dedicated protected modern signer and bootstrap, separate
   origin/key/ledger/cache/rollback and signed-v1 parity with the
   legacy protocol. Key issuance, signature and promotion require the
   existing editor-controlled approval process; test keys are never
   production trust anchors.
5. Release a new UAP CLI with trusted automatic modern routing before
   advertising modern signed short-name installation. Public **0.1.102**
   supports Pi direct-source workflows, but **does not automatically
   route to a production modern feed**. Test user/project
   add/info/update/repair/remove and immutable source pins on all three
   OS.
6. Verify exact signed snapshot, envelope, ledger, CDN/Pages and real
   production UI against the published sequence. No positive Pi
   catalog claim before this completes and post-merge E2E passes.

`registry/directory.json` carries no authored Pi target; the publisher
derives Pi as described above. A separate protected
modern-feed implementation can reuse audited v1 serializer/validation
primitives, but must never silently repurpose legacy signing identity
or weaken anti-rollback. This document is a contract, not a claim that
the modern feed has been created, authorized or released.
