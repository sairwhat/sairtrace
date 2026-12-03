# Safe remediation and recovery

## Allowed scope

Initial mutation support is restricted to explicitly eligible third-party applications for a validated primary Android user. Read-only inspection may support other users with coverage warnings; managed/work/secondary profile mutations are blocked until separate review. Never bypass policy, escalate privileges or modify system partitions. Do not support system debloating, data clearing, uninstall-all-users, factory reset or generic shell in initial scope.

| Operation | Meaning / limitation |
| --- | --- |
| Force stop | Stops eligible app temporarily; may restart later; can disrupt ongoing tasks |
| Disable (quarantine) | Requests disabled state for selected user where supported; not a sandbox or guaranteed isolation |
| Re-enable | Restores eligible app disabled state if supported; may not restore previous runtime behavior |
| Uninstall | Requests removal for selected user where supported; may erase data; effects differ by device/package state |

ADB package-manager/activity-manager operations must be fixed, version/capability-validated adapters. Do not expose raw commands in UI. No system-package removal even if Android would permit it. Block updated system apps, default/critical roles, active device/profile owners or administrators, policy-managed packages, ambiguous user identity and unknown protection state. Consider active input method, launcher, telephony, VPN, accessibility dependencies and other essential roles; if role/protection probes cannot establish eligibility, block. Denylist is supplemental, never sole protection. Advanced Mode cannot override.

## Action state machine

```mermaid
flowchart TD
  A[Select eligible package] --> B[Read-only preflight]
  B --> C{Protection and state known?}
  C -->|No| D[Block with reason]
  C -->|Yes and eligible| E[Preview consequences]
  E --> F{Fresh explicit consent?}
  F -->|No| G[Cancel]
  F -->|Yes| H[Revalidate target and journal intent]
  H --> I{Still eligible and durable?}
  I -->|No| D
  I -->|Yes| J[Execute once]
  J --> K[Read-only state verification]
  K --> L[Record verified success, failure or uncertain]
```

Show label/package ID, device alias, user, current state, action and data-loss warnings. Confirmation is action-specific, short-lived, tied to generation and expected state; no bulk destructive actions initially. Requery identity/version, protection and enabled/installed state immediately before executing; if changed, require new preview. Serialize mutations per device. Journal durable intent before execution, refuse if storage fails. No automatic retry on timeout/disconnect or uncertain response. Verify from fresh query, not stdout text alone. On restart reconcile unresolved journal entries read-only and require new consent for any new mutation.

## Recovery

Re-enable is best effort, subject to same identity and safety checks. Uninstall is not reliably reversible: reinstall may need original trusted source, compatible signature/version, split APKs and user consent; private data may be gone. No full data backup promise. Initially give trusted reinstall guidance, not automated restoration from arbitrary APKs. Record observed before/after state, result and timestamp with minimal identifiers. History is local and deletable; do not delete unresolved action journal silently. Release requires tests for denial, disconnect, changed target, journal failure and ambiguous outcomes.
