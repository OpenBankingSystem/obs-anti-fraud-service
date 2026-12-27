# Domain model

## Bounded context

*Risk* decides how much to trust two things:
- an authentication attempt, after Auth has verified the password and before MFA;
- a signed payment, before it leaves the bank.

It learns from what follows (second-factor outcomes, security changes, analyst labels) and from operators (blocks and watchlists). This context owns its decisions and its history. It never reads another service's data and never calls another service. Everything arrives through the `obs.antifraud.v1` contracts.

## Language

| Term | Meaning | Code |
| --- | --- | --- |
| Authentication attempt | One login, past the password check, as reported by a trusted workload | `domain.attempt.AuthenticationAttempt` |
| Untrusted signals | Device reference and user agent. They can be forged, so they bind idempotency and may only raise risk. Never stored | `UntrustedSignals` |
| Velocity network | The unit network velocity is counted against: the IPv4 address itself, or the IPv6 `/64` | `IpAddress.velocityNetwork()` |
| Velocity snapshot | Recent attempts for the user, attempts from the network, and distinct accounts on the network, including the current attempt | `domain.policy.VelocitySnapshot` |
| Risk rule | Deterministic check that may demand step-up or denial | `RiskRule` (sealed) |
| Risk signal | One rule's finding, such as `USER_VELOCITY:STEP_UP`. Audit evidence, never returned to callers | `RiskSignal` |
| Verdict | Combined decision, caller-visible reason, required assurance and all signals | `Verdict` |
| Risk policy | Ordered rules plus window, decision lifetime and assurance policy, identified by a revision | `RiskPolicy`, `PolicyRevision` |
| Risk assessment | One immutable, attempt-bound decision: the aggregate root | `domain.assessment.RiskAssessment` |
| Block | Time-limited `STEP_UP`/`DENY` on one customer, one network or one counterparty identifier, placed by an operator or by a protection policy | `domain.block.Block` |
| Block origin | `Operator(actor)` or `Policy(trigger)`; automatic blocks are reviewed and lifted like any other | `BlockOrigin`, `AutomaticTrigger` |
| Counterparty identifier | Account, tax ID, phone or card, normalized and validated; exists only in memory | `domain.counterparty.CounterpartyIdentifier` |
| Counterparty fingerprint | HMAC of the identifier plus a masked hint: the only form ever stored or compared | `CounterpartyFingerprint`, `IdentifierFingerprints` |
| Authentication outcome | What followed a login decision: second factor verified, rejected or exhausted | `domain.outcome.AuthenticationOutcome` |
| Security event | A producer's report of a password, factor, contact or status change | `domain.security.SecurityEvent` |
| Protection policy | When the service blocks on its own: repeated failing second factors, watchlisted contact phones, confirmed fraud | `domain.protection.ProtectionPolicy` |
| Payment instruction | A signed payment revision as described by the payment service | `domain.payment.PaymentInstruction` |
| Payment assessment | The decision for one payment revision, with its review deadline and resolution | `domain.payment.PaymentAssessment` |
| Payment history | What the client's earlier *cleared* payments say: known beneficiary, normal amounts, new-beneficiary fan-out | `PaymentHistory` |
| Review resolution, label | An analyst's release or rejection of a hold, and a conclusion about any decision | `domain.review` |
| Actor | Operator workload plus the employee it vouches for | `Actor`, `EmployeeId` |
| Case reference | Identifier of the incident that justifies an operator action; never free text | `CaseReference` |
| Rule mode | `ENFORCED` rules decide; `SHADOW` rules only record | `RuleMode`, `PolicyRule` |
| Shadow verdict | Signals from shadow rules, and the would-be decision had they been enforced | `ShadowVerdict` |
| Request fingerprint, workload identity, idempotency key | Shared kernel used by both aggregates | `domain` package |
| Request fingerprint | SHA-256 of canonical request content. A retry must match it to get the original decision | `RequestFingerprint` |

## Aggregate: `RiskAssessment`

- It is issued only for a *fresh* attempt: `attempted_at` must be within 30 seconds before to 5 seconds after server receive time.
- It is bound to exactly one caller and idempotency key, one caller and attempt, and one user.
- Once issued it is never modified. `replay` returns it only for an identical fingerprint while it is still valid. Any other content under the same key is an `IdempotencyConflict`. A replay after `validUntil` is `DecisionExpired`.
- `STEP_UP` always carries a recognized assurance policy; no other decision carries one. The reason code always agrees with the decision.
- The assessment is also the event that later velocity counts: the assessment log *is* the history.

## Aggregate: `Block`

- It targets exactly one customer, one network no broader than IPv4 `/16` or IPv6 `/32`, or one counterparty fingerprint.
- It has exactly one origin: an operator `Actor`, or a protection policy `AutomaticTrigger`.
- It is placed with an expiry later than now and at most 90 days ahead. Status is derived, never stored: `LIFTED` once lifted; otherwise `ACTIVE` until `expiresAt`, then `EXPIRED`.
- It is immutable apart from one lift. Lifting an inactive block returns it unchanged, so lift is idempotent and never revives or rewrites anything.
- Placement is idempotent per workload and key, using its own request fingerprint.
- Each block is attributed to an `Actor` and a `CaseReference` on placement, and again on lift.
- Assessments reference applied blocks by ID only. The block aggregate knows nothing about policy: `OperatorBlockRule` (logins) and `PaymentRule.ActiveBlock` (payments) translate its effect. For payments `STEP_UP` means hold.

## Aggregate: `PaymentAssessment`

- One per caller and payment revision; identical retries replay it in its *current* status.
- `ALLOW` is `CLEARED`, `DENY` is `REJECTED`. `HOLD` carries a review deadline: `PENDING_REVIEW` until an analyst resolves it, `RELEASED` or `REJECTED` afterwards, `EXPIRED` (a rejection) if nobody does in time. Status is derived, never stored.
- A resolution is written once. Releasing requires the label `LEGITIMATE`.
- Beneficiary identifiers are stored as fingerprints and hints only. Whether the beneficiary was new is recorded at decision time, because fan-out counts those attempts later.

## Aggregates: `AuthenticationOutcome` and `SecurityEvent`

- Both are immutable facts reported by other services, idempotent per caller and key (or event ID).
- An outcome is accepted only for a decision issued to the same caller, user and attempt, and not before it.
- A security event may arrive up to 30 days late. A new phone travels with `CONTACT_CHANGED` only and is fingerprinted on arrival.

## Policy

`RiskPolicy.evaluate` runs the rules in a fixed order:

1. `BlockedNetworkRule` — CIDRs from reviewed deployment configuration, always deny.
2. `OperatorBlockRule` — active blocks, operator or automatic, covering the customer or the client address; the strictest effect wins.
3. `VelocityRule(USER_VELOCITY)` — attempts for the user from any network.
4. `VelocityRule(NETWORK_VELOCITY)` — attempts from the velocity network for any users.
5. `VelocityRule(NETWORK_ACCOUNT_FAN_OUT)` — distinct users on the velocity network: credential stuffing.

Every rule has one `SignalCode`, which also names it in configuration. Each position runs either the configured rule (`ENFORCED`, or `SHADOW` if listed in `shadow-rules`), optionally followed by a `SHADOW` candidate: new thresholds, or a complete new blocklist. Shadow signals never reach the verdict's decision. They form a `ShadowVerdict` whose would-be decision combines the shadow signals with the enforced signals of every rule that has no shadow counterpart. Operator blocks are always enforced.

The most severe signal decides. Among denials, the first rule names the caller-visible reason, so a blocked network is reported as `NETWORK_POLICY_DENIED` even when velocity also denies. Rules only ever escalate; nothing can turn a signal back into `ALLOW`.

Counts are capped at the highest denial threshold in play, enforced or candidate, because more precision cannot change any outcome; this bounds the work an attacker can force. Fan-out is therefore measured among the network's most recent attempts, up to that network ceiling. Startup rejects a fan-out deny threshold above it.

The policy revision is a hash of the effective configuration, including the sorted blocked networks and the shadow configuration. Operator blocks are data, not policy, so placing or lifting a block does not change the revision. Every decision stores it, so audits and threshold tuning always know which policy decided.

### Payment policy

`PaymentRiskPolicy.evaluate` runs `ActiveBlock`, `NewBeneficiaryAfterSecurityChange`, `NewBeneficiaryAfterRiskyLogin`, `AmountAnomaly` and `BeneficiaryFanOut`, in that order. The most severe outcome wins; a block names a denial `RISK_CONTROL_DENIED`, any other rule `PAYMENT_RISK_DENIED`. Rules listed in `shadow-rules` only record; blocks are always enforced. A new beneficiary alone never stops a payment: it matters together with a fresh security change, a risky login, or many other new beneficiaries. *Risky login* means the most severe of the submitter's recent logins, not the latest. The payment service cannot say which session a payment came from, so one attacker session taints them all.

### Protection

`ProtectionPolicy` decides when the service blocks on its own:
- **Failed second factors.** After N distinct attempts with failing second factors and no success since, it blocks the customer.
- **Watchlisted contact.** When a contact phone changes to a watchlisted number, it blocks the customer with the watchlist entry's effect.
- **Confirmed fraud.** When an analyst confirms fraud on a hold, it watchlists the beneficiary account.

`AutomaticProtection` places these blocks inside the triggering transaction and never stacks a block on a subject already blocked at least as strictly.

## Use case flow

`application.ManageBlocks` places a block under an advisory lock on its workload and key, or lifts one under a row lock. Operator actions are logged with IDs only.

`application.AssessAuthenticationRisk` runs one short `READ COMMITTED` transaction with a 5-second timeout:

1. Acquire advisory locks for key, attempt, user and network in global order.
2. Read the clock *after* locking.
3. If the key exists, replay the decision (or reject it); history is not counted again.
4. Reject an attempt already assessed under another key.
5. Read the velocity snapshot and the active blocks, then issue the assessment and persist it.
6. After commit, report telemetry.

`ReportAuthenticationOutcome` and `RecordSecurityEvent` take the same user lock as login assessments, so a protection block and the next login cannot interleave. `AssessPaymentRisk` locks the key, the payment revision and the client, then reads history, blocks, the latest sensitive change and the riskiest recent login in one transaction. `ReviewDecisions` resolves a hold under a row lock and appends the label in the same transaction.

## Layers

```text
interfaces.grpc / interfaces.http   inbound adapters: wire contract, mTLS workload authorization, health
        │
application                         use cases, transaction boundaries, automatic protection; ports: SubjectLocks, *Telemetry
        │
domain                              attempt · network · policy · assessment · block · counterparty · outcome ·
                                    security · protection · payment · review (pure Java)
        ▲
infrastructure                      JDBC repositories and history readers, advisory locks, HMAC fingerprints, UUIDv7,
                                    Micrometer, configuration
```

Dependencies point inwards. The domain uses only the JDK. The application layer knows neither protobuf nor JDBC. Infrastructure never reaches into inbound adapters. `ArchitectureTest` enforces these rules on the compiled bytecode.

## Adding a rule

1. Add a `SignalCode`, and map it to an existing caller-visible `ReasonCode` unless callers truly need a new one.
2. Implement the check as a `RiskRule` with that `code()` (and add it to the `permits` list), or reuse `VelocityRule` with a new measure.
3. If it needs new history, extend `VelocitySnapshot`/`VelocityQuery` and `JdbcAttemptHistory`, keeping the scan bounded by a ceiling.
4. Register it in `RiskPolicy` in the right position and include its configuration in the revision summary.
5. Cover the combination semantics in `RiskPolicyTest` and the SQL in the integration test.
6. Release it with `FRAUD_SHADOW_RULES=<CODE>`, compare `decision` with `shadow_decision` on real traffic, then enforce it.

## Next steps worth building

- **Payment service integration:** wiring [the documented flow](payment-integration.md) into `submit`, a `UNDER_REVIEW` state and a hold resolver.
- **Customer notifications:** tell the customer about automatic blocks and held payments through the realtime service, via an outbox.
- **Decision events via an outbox:** assessments published to case management or alerting without dual writes.
- **Device continuity:** a keyed hash of the device reference per user. It may only *add* risk for unseen devices, never vouch for one.
- **Four-eyes approval** for `DENY` network blocks, or for blocks longer than a few days.
- **Coarser IPv6 aggregation:** a `/48` velocity tier for attackers who control a whole allocation.
