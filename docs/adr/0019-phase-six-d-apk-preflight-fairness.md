# ADR 0019: Phase 6D APK preflight and scan fairness

Status: Implemented on the authorized Phase 6D branch; proposed for owner review. Phase 6 and the architecture direction remain unapproved and unmerged.

## Context

An owner-reported Smart Scan transferred the full 256 MiB aggregate allowance during a single APK metadata attempt. The existing transfer was streamed to a private temporary file and remained capped; the scheduler lacked a size estimate and could allocate the entire remaining aggregate to its current candidate. Increasing caps or downloading all installed APKs would worsen resource use without fixing starvation.

## Decision under Phase 6D authorization

Before an uncached metadata read, resolve the selected profile's validated base APK and at most one matching language split, then query only their file sizes with the fixed `stat -c %s` operation. Parse exactly one positive decimal size per path under a 4 KiB output cap and five-second timeout. Bind the request to the current ADB serial/transport and Android profile; check cancellation and session validity before returning the estimate.

Reserve an equal, fixed portion of the already existing aggregate transfer limit for each metadata candidate selected in the current scan. If an estimated set exceeds that share, mark its metadata section skipped/deferred before archive transfer and preserve other sections. Do not recycle the share of deferred or cached candidates. For a candidate within the share, pass the smaller of its reservation and the remaining aggregate (minus the stream sentinel) to the existing streamed reader. Do not alter the aggregate, per-file, staging, parser, timeout or cancellation bounds.

## Alternatives considered

- Increase the Smart/Deep aggregate or per-APK bounds: rejected because it does not prevent a single attempt from starving other candidates and increases resource exposure.
- Retrieve every APK or all splits: rejected because it violates bounded transfer and privacy goals.
- Add selective remote ZIP/resource extraction now: deferred; Android shell compatibility and archive/signature safety remain unproven (see ADR 0018).
- Schedule all estimates up front and globally sort by size: deferred; it would add preflight processes and change candidate priority/rotation without evidence that the sorting cost improves detection coverage.
- Keep the existing scheduler without preflight: rejected for the reported single-candidate exhaustion case.

## Consequences and limitations

- One selected candidate cannot consume bytes reserved for another candidate in the same scan, even when it is first in the queue.
- A package update between `stat` and `cat` can invalidate the estimate. The actual stream remains capped, and transfer-limit failures remain explicit partial results.
- Fixed shares can leave aggregate capacity unused, especially after deferrals or valid cache hits. Large apps may be deferred even where aggregate capacity remains. The UI reports estimated/deferred counts in Advanced Mode; no absence or safety conclusion follows.
- Each uncached candidate adds a bounded `stat` subprocess/control round trip after path resolution. Smart and Deep candidate counts bound this overhead to at most four and twelve estimates. Reusing users/session data and batching path-size operations remain optimization candidates; neither is implemented here.
- Real-device measurement is one Android 13 Galaxy A71 service scan, not a performance distribution. The current algorithm is a fairness mitigation, not a coverage solution or accuracy improvement.

## Verification and approval boundary

Automated tests cover valid/malformed APK size responses, explicit profile/session binding, no APK read during estimate, oversized candidate deferral and bounded read shares. Real-device result and exact checks are recorded in [TESTING](../TESTING.md). The Galaxy A71 remains read-only. The owner has authorized implementation for Phase 6D but has not approved Phase 6 or this architecture for merge. Phase 7 remains unauthorized.
