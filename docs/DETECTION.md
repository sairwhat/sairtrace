# Detection and activity tracing

## Evidence model

Separate observations (facts as seen by a particular probe) from inferences (rule findings). Each observation carries source, time, target user, status and diagnostic reason. Each finding includes rule ID/version, supporting and counter-evidence, strength and explanation. Unknown, stale, unavailable and conflicting evidence remain explicit. No missing data counts as a negative detection or clean result.

Proposed display categories: `No indicators observed` (within coverage only), `Review suggested`, `Elevated suspicion`, `Known threat match` (only if reliable, specific reputation evidence later supports it), `Inconclusive`. No numerical malware probability or arbitrary confidence percentages. Final thresholds require Phase 6 approval and fixture validation. Protection status is independent of suspicion and always dominates removal eligibility.

| Rule candidate | Evidence | Caveat |
| --- | --- | --- |
| META-01 | Resolved label empty/whitespace/invisible characters | Unresolved locale/resource is different; legitimate blank labels exist |
| META-02 | Resolved icon visually transparent or effectively blank | Adaptive icon layers, density, theme and decoding can affect appearance; missing is distinct |
| META-03 | No enabled launcher entry for selected user | Legitimate services, plugins, disabled apps and work profiles |
| ID-01 | Label resembles OS component but identity differs from trusted reference | Names and package prefixes are not proof; signer rotation and OEM differences |
| SRC-01 | Observable install source and recent installation | Sideloading is not malware; unknown source is not automatically suspicious |
| PER-01 | Granted overlay/app-op or enabled accessibility capability | Legitimate use is common; declared permissions alone insufficient |
| TRACE-01 | Observable package/window/activity correlates with incident | Foreground may belong to browser, system UI or victim app; attribution uncertain |
| REP-01 | Exact hash or verified specific signer match from vetted source | Optional later; stale, broad or conflicting matches need review |

APK identity: Phase 4 reads the base and accessible split APKs and extracts descriptive certificate fields; it does not verify signatures, establish trust, or compute a verified signer verdict. Any later signature-verification requirement must use apksigner or a reviewed equivalent and record the exact verification result. Preserve label/resource locale and resolution context. Tool failures do not imply malware. Do not execute code or use untrusted package metadata as a file path. Rules are deterministic, versioned and tested with positive/negative controls; changes reviewed by owner. Missing, blank or transparent names/icons alone remain neutral observations and must not be scored as malicious.

Phase 5 exposes requested/granted permission evidence, AppOps modes and supported special-access observations for manual review. It does not evaluate the PER-01 candidate as a rule, assign risk, or classify an application as malicious. A declared capability, enabled access, default AppOps mode, missing result or unknown state is not by itself a threat finding.

## Guided trace

1. User explicitly starts a bounded session on selected authorized device/user and reproduces issue.
2. Collect only necessary diagnostic fields from supported activity/window/system sources (e.g. capability-gated `dumpsys`, narrowly scoped logs if available). Avoid screenshots, accessibility capture, private messages and unrestricted raw logs. Process sensitive output transiently and redact before retention.
3. User marks incident time; normalize timestamps and correlate candidate observations in a bounded window. Distinguish foreground ownership, overlay clues and launch association; none necessarily proves who caused an ad.
4. Present candidate packages, exact supporting evidence, alternative explanations and coverage; no evidence yields inconclusive. User can inspect candidates and separately choose safe action.
5. Stop on cancel, disconnect, app exit or session timeout. Proposed default session cap 5 minutes, to validate in Phase 7. No monitoring outside explicit session.

## Evaluation

Use benign fixture apps and representative legitimate apps; measure false positives and detection coverage separately. Test normal browser notifications, system UI, accessibility tools, overlay utilities, missing metadata and competing activity. Real adware attribution is best effort; no blanket guarantee of source identification. Do not introduce AI or YARA-X until independently justified and approved.
