# Signed Directory publication ledger

Directory publication is a static, Git-backed security boundary. There is no
publication service, database, or transparency-log platform. Reviewed data on
`main` is prepared without secrets; a protected environment signs one bounded
canonical candidate and appends it to the protected publication branch.

## Modern schema-1 foundation (not activated)

`scripts/directory_feed_contract.py` defines two fixed publication lineages.
Existing entrypoints still select the legacy contract. Its signed history,
sequence namespace, signing identity and 14-client boundary remain unchanged.
The modern entrypoints reuse preparation, evidence trust, signing, ledger
validation and immutable append validation. They do not select a profile from
candidate data, command-line options or environment variables.

| Contract | Legacy | Modern reservation |
| --- | --- | --- |
| Artifact directory | `registry/schemas/1` | `registry/modern/schemas/1` |
| Ledger ref | `refs/heads/directory-publication-ledger` | `refs/heads/directory-modern-publication-ledger` |
| Sequence tag prefix | `directory-publication-schema-1-sequence-` | `directory-modern-publication-schema-1-sequence-` |
| Reviewed trust files | `registry/publication/{config,trusted-keys}.json` | `registry/publication/modern/{config,trusted-keys}.json` |
| Signing secret | `DIRECTORY_ED25519_PRIVATE_KEY` | `DIRECTORY_MODERN_ED25519_PRIVATE_KEY` |
| Current evidence shape begins at | Sequence 15 | Sequence 1 |

Both lineages use snapshot schema 1 and the same canonical bytes and signature
framing. Their snapshot schemas reference shared record definitions; the legacy
schema retains its exact historical evidence cutover. The modern publisher
accepts the known IDs from the pinned client contract, without creating any
target, scope, evidence or release-policy grants from those IDs.

`prepare_modern_directory_publication.py` and
`sign_modern_directory_publication.py` accept only the modern trust files at
their fixed reviewed source paths. They reject symlink redirection and any key
ID or public key reused from legacy trust. The modern files are deliberately
absent, so the entrypoints fail before reading a candidate, using a signing
secret or writing publication output. Tests provision existing fixture keys
only in disposable source trees.

This change does not connect modern publication to protected CAS mutation,
promotion or Pages deployment. Before activation, a separate reviewed change
must provision an independent protected signing key and evidence-trust policy;
protect the modern ledger, immutable sequence tags and launch/promotion controls;
bind the actual origin, bootstrap and cache namespace in each consumer; and
connect those controls to the shared publication and deployment workflow. That
change must verify exact-source compatibility evidence for each new signed
target, old-client readability, cross-feed rejection, rollback protection,
retry behavior and append-only history. No modern production origin, key,
bootstrap, target grant or approval is established by this foundation.

### Modern publication mechanics (still not activated)

The [mechanics plan](../../docs/plans/2026-11-14-modern-publication-mechanics.md)
extends the shared CAS, verifier, observer and compositor through the same fixed
contract. `modern_directory_publication_cas.py` uses only the modern ledger,
sequence tags, `directory-modern-publication-schema-1-promotion-intent-*` and
`directory-modern-publication-schema-1-production`. Existing legacy commands and
their Discovery/Security interleaving are unchanged. Modern rejects foreign
ledger interleaving; its materialized commit is a single-parent, same-tree child
of its signed commit. It never authorizes changes to site or sibling feed bytes.

The fixed reviewed file `registry/publication/modern/production-marker.json`
must contain exactly `contract_version` (1), `marker_ref`, `sequence_tag_prefix`,
`bootstrap_ledger_commit`, `origin` and `publisher_app_id`. Ref values must match
the fixed modern contract, the bootstrap must be an immutable full commit ID,
and the HTTPS origin must use the fixed modern path and an authority independent
of the existing legacy production origin (including hostname/port aliases).
The file and modern public key remain absent. No command can substitute a
different configuration, key file or origin through arguments or environment.
The initial seed establishes ancestry only; the first composition requires an
approved immutable intent and records no production marker until deployment.

`modern_pages_compositor.py plan --repo REPO --output PLAN` selects the existing
approved legacy site and current Discovery/Security feeds, then overlays only
`registry/modern/schemas/1` from the approved modern publication. It records both
plans, the exact combined Git tree and a digest of all relevant refs.
`modern_pages_compositor.py require-current --repo REPO --plan PLAN` recomputes
and compares that complete identity. Both legacy-triggered and modern-triggered
deployments must use this combined path after activation: neither a historical
legacy tree nor a whole modern ledger can be deployed on its own.

`verify_modern_directory_publication.py` verifies a local `--feed` directory with
the fixed modern public trust and sequence-1 evidence rules.
`observe_modern_directory_publication.py --repo REPO --plan PLAN --output RECEIPT`
rechecks the combined plan, verifies the bounded public response, compares its
sequence, publication ID, source and digest to the selected signed Git object,
then rechecks the refs again. The private receipt derives the modern ledger
commit, legacy ledger commit and composition tree from that verified plan.
This proves exact publication readback; it does not attest client runtime.

The modern `evidence-publish` legacy bootstrap operation is intentionally
refused. Modern evidence belongs in the reviewed source of a subsequent signed
publication, rather than as an unrelated append to its isolated ledger.
Protected App/ref/environment provisioning, actual public trust and origin,
the existing serialized production workflow and external Pages success receipt
remain separate activation gates. No production workflow is changed here.

## Artifact contract

Schema 1 is served below `registry/schemas/1/`. Historical snapshot and
envelope names are zero-padded sequences and are immutable. `latest.json`
contains only the sequence, two relative same-origin paths, and the client fetch
contract. Clients must independently enforce HTTPS, response limits, at most
two same-origin redirects, no credential forwarding on redirects, detached
SHA-256, the domain-separated Ed25519 signature, supported schema, expiry, and
their effective sequence floor. The pointer is never an authority by itself.

Snapshot bytes use sorted-key, integer-only, NFC UTF-8 JSON with no insignificant
whitespace and one final LF. The signature input is the ASCII domain
`UAP-DIRECTORY-SNAPSHOT-ED25519-V1`, a NUL byte, the eight-byte big-endian
snapshot length, and the exact snapshot bytes. The envelope separately records
the SHA-256 digest of those exact bytes.

Distribution suspension and release policy are separate. A suspended
distribution remains historical but cannot be used for install, new target, or
update. Release revocation is terminal and blocks install, new target, repair,
and rematerialization; safe removal and update to another non-revoked release
remain possible. Evidence pointer or compatibility-policy changes advance only
the snapshot sequence. A renewal advances snapshot sequence and expiry
without allocating a package release. Unchanged releases reuse their original
signed source revision and `published_at` value even if `main` has advanced.
The no-secret preparer reads only canonical `registry/directory.json`, validates
every new in-repository release against the checked-out post-merge tree, and
reacquires every new or newly eligible external release at its reviewed full
SHA. It leaves new release timestamps unset; the privileged signer assigns them
from its own publication clock exactly once. Products, distributions, release
sequences, policies, current evidence pointers, and revocations come from the
canonical Directory model rather than publication configuration. A package-byte
change must allocate a higher distribution release sequence; unchanged signed
releases retain their exact source revision and original `published_at`.

Evidence entries in review source are pointers, not signed summaries. The
preparer fetches the artifact blob from the exact repository commit and path,
checks its SHA-256 and evidence-artifact schema, and derives every signed
summary field from those verified bytes. A `github_actions` pointer is accepted
only when `/usr/bin/gh attestation verify` proves the blob was attested by a
workflow with a code-owned `trusted_evidence_workflows` policy. That policy
binds the attestation to one protected source ref and requires its source digest
to equal the evidence artifact commit. Self-hosted runner attestations are
denied unless the reviewed policy explicitly permits them. A
`reviewed_external` pointer is accepted only when its complete repository,
revision, path, and digest tuple is present in the code-owned
`trusted_external_evidence` list. Both lists are empty by default. Missing,
malformed, digest-mismatched, unattested, or merely self-asserted evidence fails
before a candidate exists; the signing seed is not present during any fetch or
attestation operation.

## Required repository configuration

Before enabling `.github/workflows/directory-publication.yml`:

1. Generate an Ed25519 seed in an approved offline/KMS-backed process. Never
   commit it. Add its 32-byte public key (standard base64) and stable key ID to
   `trusted-keys.json` through trusted CODEOWNER review.
2. Create a dedicated GitHub App named `uap-directory-publisher`, install it
   only on this repository, and grant exactly repository **Contents: read and
   write** (plus GitHub's implicit Metadata read). Grant no Actions, Pages,
   Administration, Workflows, Environments, or other permission. Its installation
   token is the only credential allowed to update the ledger branch or create
   publication-floor tags; the workflow's generic `GITHUB_TOKEN` stays read-only.
3. Create the active repository rulesets. The ledger branch update gate targets only
   `directory-publication-ledger`, enables **Restrict updates**, and names only
   the installed `uap-directory-publisher` App as an always-allowed bypass actor.
   A second branch immutability guard targets the same branch, blocks deletion
   and force pushes, requires linear history, and has **no bypass actors**. The
   tag creation gate targets `directory-publication-schema-1-sequence-*`, enables
   **Restrict creations**, and names only that App as an always-allowed bypass
   actor. A second tag immutability guard targets the same pattern, enables
   **Restrict updates** and **Restrict deletions**, and has **no bypass actors**.
   Layering the no-bypass guards means even the publisher cannot reset the branch
   or alter a floor tag. Do not add repository administrators, maintainers,
   teams, users, deploy keys, GitHub Actions, or the repository's generic Actions
   identity as a bypass actor; do not enable administrator bypass. The
   launch-approval tag creation gate targets only
   `directory-publication-schema-1-launch-approved`, enables **Restrict
   creations**, and names only the installed App as an always-allowed bypass
   actor. Its paired immutability guard enables **Restrict updates** and
   **Restrict deletions** with **no bypass actors**. This fixed tag is absent
   before launch and has no writer in the current workflows; never create,
   move, or delete it manually.
   The production marker gate targets only
   `directory-publication-schema-1-production`, restricts creations and updates,
   and names only the installed App as an always-allowed bypass actor. Its
   deletion guard blocks deletion with **no bypass actors**. Unlike sequence and
   launch-approval tags, this marker moves: every publication advances it in
   the same atomic push as the ledger, before Pages is deployed. It names the
   publication Pages must serve, not proof that Pages already serves it.
   Before enabling the Pages compositor, add a creation gate named
   `Directory promotion intent publisher creation` targeting only
   `directory-publication-schema-1-promotion-intent-*`, with **Restrict
   creations** and only the installed publisher App (Integration actor
   `4684827`) as always-allowed bypass. Add a separate guard named
   `Directory promotion intent immutable` for the same exact prefix with
   **Restrict updates** and **Restrict deletions** and **no bypass actors**.
   The compositor checks the publicly readable names, active state, exact
   namespace, and rule types before trusting an intent. GitHub omits bypass
   actors from read-only API responses, so an owner must verify the exact
   publisher-only creation bypass and no-bypass immutability with `gh` using
   an administration-capable session immediately before cutover. Later ruleset
   administration remains a trusted control-plane boundary; do not present
   the read-only runtime check as proof of the hidden bypass lists.
   In addition, split `main` protection into two rulesets. The `main`
   update/review gate must retain required PRs, strict portable-catalog status
   checks, and resolved conversations for everyone. The publisher App does not
   push to `main`. Its always-allowed bypass there exists only so that the
   previous workflow still works after a rollback; remove it once several
   scheduled publications have succeeded. Reverting code does not restore it.
   For a solo owner, set `required_approving_review_count=0`,
   `require_last_push_approval=false`, and `require_extra_approval_for_unattributed_changes=false`.
   These settings remove an unavailable second-account approval, not PR/CI gates or any bypass/immutability protection.
   In a solo-maintainer repository, the Repository administrators role may also
   receive `pull_request`-only bypass so an explicitly approved green PR remains
   mergeable. It must never receive always-allowed bypass or permission to push
   directly to `main`.
   The separate `main` immutability guard must block deletion and force pushes,
   require linear history, and have **no bypass actors**.
4. Create the `directory-publication` environment and restrict it to protected
   branches. That restriction and the review of `main` are its only protection:
   it has no required reviewers, and administrators can bypass its rules. It
   holds the environment secrets
   `DIRECTORY_ED25519_PRIVATE_KEY` (the base64 32-byte seed),
   `DIRECTORY_PUBLISHER_APP_ID` and `DIRECTORY_PUBLISHER_APP_PRIVATE_KEY`. Only
   the `publish` job and the compositor's marker job name this environment. Set
   the variable `DIRECTORY_SIGNING_KEY_ID` to the reviewed key ID. Never use
   repository-level copies of these secrets. Do not add a required reviewer: a
   waiting approval would delay renewals and hold the publication queue. The
   `directory-publication-materialization` environment is unused and is kept
   only for rollback.
5. `directory-publication-ledger` was initialized once from the Pages seed tree;
   `ledger-contract.json` records that seed. No workflow can initialize it
   again. Missing pointers, a non-descendant branch, or a gap in the sequence
   tags fails closed. Never delete or recreate the ledger or its tags.
6. With two or more maintainers, require separate CODEOWNER approval for the
   publication scripts, schemas, workflow, and this configuration. While solo,
   use step 3's main policy; retain stale-approval dismissal, conversation resolution, and status checks.
7. Configure GitHub Pages for GitHub Actions. The `Pages` workflow only
   validates pull-request previews; production is deployed by the compositor.
8. Keep Actions restricted to immutable action SHAs and disallow workflows from
   approving pull requests. Do not add publication secrets to pull-request or
   `pull_request_target` workflows.

The checked-in trusted-key set contains the reviewed launch public key
`uap-directory-2026-01`; its private seed is not in the repository. Test private
seeds and rotation keys exist only under
`tests/fixtures/directory-publication/`. Before launch, independently derive the
public key from the environment seed and confirm it byte-for-byte against this
entry.

The App-token action is pinned to immutable commit
`bcd2ba49218906704ab6c1aa796996da409d3eb1` (`v3.2.0`). Re-verify a proposed
upgrade from a trusted terminal with `gh api` against the action's release tag
and Git tag object before changing that SHA; do not obtain pins from rendered
browser pages.

## Operation and recovery

`directory-publication.yml` runs after a push to `main` that changes a plugin,
the Directory or its trust files, every day, and on manual dispatch. Runs
queue; none is dropped or cancelled. Each run has these jobs:

1. `prepare` (no secrets, no npm) takes the current tip of `main` and the
   sequence floor from the immutable tags, verifies packages and evidence, and
   builds the exact unsigned snapshot. If the content equals the current
   publication and at least 20 days of validity remain, nothing is published.
   The daily run therefore renews a 30-day snapshot after about 10 days, and a
   failing renewal is retried daily for about 20 days before it expires.
2. `build_site` runs npm on those snapshot bytes. Its output is untrusted: later
   jobs take only the site archive from it.
3. `publish` is the only job with secrets. It installs no npm or Python package
   and takes the source commit, candidate and digests from `prepare` alone. It
   requires the source commit to be on `main`, signs, requires the signed bytes
   to equal the prepared snapshot, and rejects a site archive with unsafe paths
   or files below `registry`, `discovery` or `security`. A pinned released CLI,
   run by a separate system user, must then accept the signed feed; when only the
   validity is renewed, it does not have to download an upstream package. The App
   token is minted after that. One atomic push with exact leases moves the
   ledger, creates the sequence tag and moves the production tag. If Discovery
   or Security appended first, the same signed and site bytes are rebuilt on the
   new head. `main` is never pushed.
4. `deploy` calls the Pages compositor. A push or dispatch with nothing to
   publish still deploys, to repair a stale site. A daily run does not: the
   compositor has its own six-hour schedule.
5. `verify_live` (no secrets) requires Pages to serve the published sequence, or
   the current one if nothing was published, with a valid signature.

`source_commit` is the published commit of `main`. Snapshots up to sequence 51
name a generated marker commit instead; those commits stay in `main` history.

### After a failure

A run that fails before the push has changed nothing, and the next run starts
from the same ledger. The remote refs, not the reply to the push, decide whether
a push succeeded. There is no staged state to resume or supersede.

- Rerun the failed jobs, within one day while the artifacts exist. `publish`
  reproduces the same commits and accepts a push that had already succeeded.
- Otherwise rerun all jobs or dispatch the workflow. A run that already published
  is recognized by its publication ID and only deploys.
- Once a newer run has published, an older run can no longer publish: it fails
  and changes nothing. Dispatch a new run instead of repeating it.
- If only `deploy` failed, rerun it, dispatch the compositor, or wait for its
  six-hour schedule.
- To publish a site-only change, a signing-key switch or a new sequence with the
  same content, dispatch with `force`.
- Correct bad content with a reviewed higher sequence. Never move the ledger or a
  sequence tag back.

Do not rerun a run that started before this flow was introduced: it uses the
workflow of its own commit, which pushes to `main` and stages a sequence.

GitHub disables cron workflows in a public repository after 60 days without
repository activity. The daily `keepalive` job re-enables every workflow that is
active or was disabled for inactivity, and leaves manually disabled ones alone.

### Renewing when `main` cannot be published

Changed content must pass `prepare` and the full gate, so while it fails the
current snapshot is not renewed either, and clients reject it after it expires.
Nothing can sign around these checks: the seed exists only in the environment.
If a fix will not land in time, make `main` match the published content again:

1. Read `source_commit` from the live snapshot and compare
   `git diff <source_commit> origin/main -- plugins registry/directory.json`.
2. Revert the failing changes, and everything else in that diff, through a pull
   request. The content is then unchanged, so with less than 20 days left the
   next run renews it, and its gate downloads no upstream package.
3. Dispatch without `force`, which would require the full gate again. Reapply
   the reverted changes after the renewal.

### Checks that no longer gate publication

The client matrix, the eleven source-policy cases and the account-runtime
ceremony are not part of publication. `catalog-publication-readiness.yml` has no
caller. No promotion intents are created after sequence 51 and no launch-approval
tag exists; the compositor still validates the existing intents. A package that
breaks one client can therefore be published if pull-request validation and the
released-CLI gate accept it. Missing account results remain untested and must not
update the hero matrix.

### Production observation and Pages composition

The scheduled production observer resolves
`directory-publication-schema-1-production`, derives the signed identity from
that exact ledger commit, and compares it byte-for-byte with Pages. Before the
first protected deployment creates this marker, `production-marker.json`
selects the already deployed sequence-13 materialized child as a one-time
bootstrap and binds it to the sequence-13 tag. A Pages-only job lock with a
bounded queue rereads all refs after acquisition, selects the highest eligible
protected intent by sequence, and overlays the latest authenticated Discovery
and Security feeds. It rechecks signatures, expiry, policy, ref identity, and
all prior external Pages deployment terminal receipts immediately before
dispatch. One nonterminal deployment from its exact current Actions job/attempt
is expected; any other or ambiguous one stops deployment. A failed environment
receipt alone does not prove that the Pages backend stopped: pre-dispatch
skipped and action-success steps are safe, but a started failed/cancelled
deploy action requires separate backend evidence before another deploy.
An inactive historical receipt is safe only with an earlier success status
for that same deployment. A cancelled caller
after append is repaired by the six-hour compositor schedule or manual dispatch.
The schedule may redeploy unchanged bytes (at most four scheduled attempts per
day). The checked-in `pages-deployment-frontier.json` records the one
owner-audited cutover baseline, including its exact successful environment
status and the canceled pre-cutover backend receipt. Before the durable
checkpoint branch is initialized, GitHub must still return that exact success
status. After initialization, only statuses newer than the authenticated
checkpoint frontier are scanned, with a 10,000-deployment bound. If the
baseline status becomes unavailable before initialization, deployment fails
closed. After Pages succeeds, a separate protected job checks that exact
run/attempt's successful Pages deployment receipt and advances the production
marker monotonically; a late older marker job reports superseded rather than
rolling it back. A Directory publication has already moved the marker in its own
push, so this job then has nothing to do and is skipped. Marker jobs do not hold
the Pages lock and use a separate bounded FIFO queue, so a waiting one never
blocks a deployment or feed signing. Staged ledger
`HEAD` is never treated as production by itself.

### Durable Pages deployment checkpoint

Before enabling the checkpoint writer, add two active repository branch rulesets
targeting only `refs/heads/pages-publication-checkpoints`:

1. `Pages checkpoint publisher updates` restricts **creation** and **update**;
   only the installed Discovery publisher App (Integration actor `4684827`) has
   an always-allowed bypass.
2. `Pages checkpoint immutable history` blocks **deletion** and
   **non-fast-forward** updates and requires linear history, with no bypass
   actors. This includes the publisher App.

Verify both bypass lists and the absence of a preexisting checkpoint branch
with an administration-capable `gh` session at cutover.
The read-only runtime API may omit bypass actors, so the workflow checks every
visible rule but cannot prove a hidden list. The same App's
`DISCOVERY_PUBLISHER_APP_ID` and `DISCOVERY_PUBLISHER_APP_PRIVATE_KEY` are read
from the `discovery-publication` environment; no Directory approval or signing
credential is used. The branch is separate from the Directory ledger and
production marker. Never create or reset it manually.

The first writer run verifies the checked-in baseline's exact deployment and
success status while GitHub still returns them, then creates an orphan root
commit containing only canonical `checkpoint.json`. Every later commit has
one parent and records its previous commit, baseline manifest SHA-256, observed
deployment listing, highest closed deployment, exact terminal evidence for
the newly closed prefix, and any reclosed older deployments. The workflow authenticates the active rulesets and
the entire fast-forward chain before trusting its head. Its old receipts stay
in protected Git history when Actions job/status retention expires; runtime
then skips only deployments at or below the authenticated frontier. A changed,
malformed, or untrusted branch fails closed. If the branch is absent, the
checked-in baseline still requires live status evidence; it cannot be silently
treated as a durable checkpoint.

The writer runs after each successful Pages compose with the Pages concurrency
group, using the `discovery-publication` environment because a GitHub job has
only one environment. The six-hour schedule and manual dispatch also run it
after a failed compose, allowing catch-up when a completed deployment was left
without a checkpoint. It scans up to 10,000 deployment records in descending
ID order until it reaches the exact prior frontier, then advances oldest-first only
through exact success, prior success behind an inactive status, a completed
skipped/successful deploy action, or a uniquely bound backend cancellation.
An environment job cancelled before runner assignment may also close when its
exact completed job has no assigned runner or steps, its source SHA matches the
deployment, and the Pages backend independently reports cancellation. The
checkpoint retains the job identity and these facts as terminal evidence.
An in-flight or ambiguous deployment stops the prefix; a failed/inactive
environment status alone never closes it. A compare-and-swap Git push, exact
readback after an uncertain response, and bounded retry resolve competing
writers without resetting history. Failure to find the old frontier or to
authenticate any historical checkpoint is a deployment stop, not a reason to
skip unknown records. Operator recovery is to restore API proof or resolve the
specific external deployment before retrying the scheduled/manual workflow.

Each archived receipt also pins the deployment's `updated_at`. Before any new
deploy or marker advance, the workflow compares every archived deployment in
the bounded listing with that value. A late status or new run on an old ID
blocks until the checkpoint writer obtains exact terminal proof and appends a
`reclosed_delta`. An inactive status with its prior success can be reclosed;
a fresh in-progress backend cannot. This check reads deployment metadata, not
expired historical statuses. If metadata or the old deployment disappears,
the boundary fails closed.

The writer waits up to five seconds for the latest status timestamp second
to close, then rereads the exact deployment and latest status before its CAS
push. It validates the candidate with the same full ancestry checker used by
readers before publishing an immutable root or append. During the first day
after each archived receipt, preflight also compares its latest status ID,
state, and job URL to catch a same-second status collision. An exact current
Pages run/job may pass the archived freshness check while its own deployment
is still in progress, including if GitHub reuses an old environment deployment
ID. Other runs remain blocked; the writer must reclose that ID after success.

The compositor refuses expired Directory or feed snapshots even when their
immutable provenance is valid. If Pages is stale or lost, dispatch the
compositor after external deployment status becomes terminal. A Directory
rollback is a newly reviewed, higher-sequence snapshot. Never rewrite, delete,
or re-serve an older historical artifact.

### Pages compositor cutover and rollback

Before merging a workflow change from the older shared-lock deployers, use
`gh run list` and `gh run view` for the Directory, Discovery, and Security
workflows. Drain every old YAML Pages job, including queued and waiting runs;
cancel only an explicitly identified unsigned old run after checking its job
state. An old queued run retains the old YAML and can otherwise deploy stale
bytes after the new compositor starts. Do not merge while any old Pages deploy
or external `github-pages` deployment is nonterminal.

The repository owner then installs the paired promotion-intent tag rulesets
specified above and reads both back with administration-capable `gh api` to
verify actor `4684827` is the sole creation bypass and update/deletion have
none. Do not create an intent while the namespace is unprotected. Verify the
new workflow and exact-head CI, then use an approved Directory canary and a
feed append to prove latest recomposition, marker advancement, and production
observations. The compositor itself rechecks the readable policy at runtime.

For rollback, first stop new callers and drain or safely cancel exact active
Pages jobs; wait for all external Pages deployment statuses to become terminal.
Revert the workflow code through a reviewed change, preserving the signed
ledger, immutable intent tags, production marker, and rulesets. Never delete
or move those refs to undo a release. Resume from the latest authenticated
state with a higher Directory sequence when needed.

Key rotation has one concrete overlap/retirement gate:

1. Add the next reviewed public key and release a stable CLI that embeds both
   current and next keys. Do not switch the signer yet.
2. Switch `DIRECTORY_SIGNING_KEY_ID` only after that dual-key CLI is at or below
   every active release policy's `minimum_installer_version` and its bootstrap,
   current-key, and next-key verification tests pass in release CI.
3. Publish at least one next-key snapshot, then retain both keys in new clients
   for at least one full 30-day maximum snapshot lifetime after the last
   current-key snapshot expires. Retirement is allowed only when no unexpired
   current-key snapshot can satisfy the supported client's floor.
4. A later CLI may remove the retired key. Keep it in this publisher ledger
   trust file permanently so the append process can verify contiguous history.

No committee or separate key service is required, and no test key is permitted
in this file.
