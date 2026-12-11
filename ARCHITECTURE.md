# Go Runtime adapter

The application authenticates callers, resolves resources, owns provider
credentials and performs business operations. The Go SDK freezes bounded inputs,
signs exact context and calls one loopback sidecar. The sidecar evaluates signed
Rails; AuthRail retains configuration, approvals, Actions and execution evidence.
The SDK has no independent Rail engine or deployment credential.

Observe checks are advisory and preserve the business callback's result. Enforce
requires retained permission and an acknowledged fresh execution start before
invoking the callback. Result checks can withhold output after an effect; they
cannot undo it. Unknown ownership/effects require the existing provider lookup,
execution checkpoint and signed reconciliation paths, never a blind callback retry.

When managed Data and Contextual AI are both active, preparation refreshes only
current registered Data sources once after interpretation. A changed canonical
input requires newly issued contextual findings for the same identity, selected
material and pinned bundle. Caller-owned facts remain caller-owned. Evaluation,
approval continuation and execution receipts bind the final detached snapshot;
this refresh never repeats the business callback.

## Contextual fallback preparation

Before disclosing selected text for Policy Contextual AI, the adapter sends the
normal signed evaluation envelope to local `POST /contextual-requirements`. The
sidecar checks deterministic rules first and returns a v2 plan only for eligible
indeterminate Policy Rails. Known decisions and missing ordinary data do not
become model requests. The plan supplies exact fields without private business
instructions. The sidecar owns the decision; the SDK does not infer eligibility.

The adapter selects only reviewed text fields and preserves Guard disclosure
checks, material bounds, deadlines and bundle fences. A v2 reading proof binds the
exact request, Action version, phase, input, caller, selected material and executor
key. The returned signed outcome is opaque to the adapter and reaches the final
evaluator without any assessment ID or locally invented answer. Trusted AI
uncertainty requires approval; a missing or invalid finding cannot allow execution.
Managed Data refresh still rebinds findings when the canonical input changes.

Published v1 typed-assessment Rails remain readable through the legacy contract.
The separate application-owned Data extraction helpers retain their existing
reviewed question and provenance model.

## Managed session ownership

The adapter-authenticated local sidecar owns session admission and retirement,
monotonic generations and hook sequences, and atomic private-journal checkpoints.
`TrajectorySnapshot.Generation` and `Sequence` participate in the canonical input
digest. Call and result reuse the same frozen snapshot and hook sequence.
Applications coordinate concurrent preparation and inspect the sidecar's durable
next sequence after interruption.

Completed read hooks compact into ordered verified history and the latest
completed result replay fingerprint. Older compacted sequences cannot become
fresh calls. Retirement removes one exact generation and retains the issuance
watermark, while queued evidence and unknown business effects retain their
existing owners. Explicit legacy migration disables unversioned admissions before
freeing legacy histories; ordinary admission never performs migration implicitly.

A session journal belongs to one sidecar instance. These client methods do not
provide shared replica storage, central approval authority or business recovery.

Direct customer fact-reader and extraction helpers bound the caller’s wait by the reviewed timeout and discard late values/errors. Cancellation is delivered to the callback, but the application still owns its requests, handles and cleanup. A callback that ignores context may keep its goroutine running; its eventual completion send is buffered and does not wait for the abandoned caller. A callback panic becomes unavailable context. Automatic Data deadlines remain a separate outer boundary. No callback failure or uncertain value retries a business write.

## Connection identity

`Connect` obtains organisation/deployment IDs from adapter-authenticated loopback
`GET /integration-operations`. It requires a current unexpired verified configuration
and binds the resolved IDs into subsequent application proofs. Discovery has a
bounded response and deadline and never follows redirects. It holds no deployment
credential and does not transmit the application private key. `NewClient` remains
available for callers with explicit identity values.

### Targeted Guard redaction

Version-pinned v2 processors replace detected sensitive spans and preserve
surrounding text. Selected credential, email and payment-card categories can
share one exact-target processor. A recognised unterminated private-key block is
removed through the end of the selected text. Reserved identities cannot be
replaced by caller handlers. Existing v1 whole-field processors retain their
original semantics. The sidecar's exact operation/phase plan still owns which
content may change and what evidence is required.
