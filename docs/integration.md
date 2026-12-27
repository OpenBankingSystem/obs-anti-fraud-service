# Authentication integration

Auth calls `obs.antifraud.v1.AuthenticationRiskService/AssessAuthenticationRisk` with its mTLS certificate, and reports what followed through `ReportAuthenticationOutcome`. Set `FRAUD_RISK_CALLERS` to Auth's exact SPIFFE URI and `AUTH_ANTI_FRAUD_ADDRESS=dns:///obs-anti-fraud-service:9096` (or the local hostname/port matching the certificate). Anti-fraud has no outbound RPC dependencies.

Auth must explicitly allow the recognized `customer-login-mfa-v1` policy in `auth.login.step-up-policies`, and its MFA service must implement that same policy. Current Auth already combines `ALLOW` with baseline MFA. A `DENY`, dependency error, expired response or unknown step-up policy prevents authentication. Risk decisions never establish a session themselves.

The request binds canonical UUIDv7 `user_id` and `authentication_attempt_id`, a caller-scoped idempotency key of at most 128 characters, a required protobuf `attempted_at`, a trusted literal client IP, and a required bounded `client_application_id`. New assessments accept timestamps from 30 seconds in the past through 5 seconds in the future. Idempotent replay may occur later while the original decision remains valid. Response echoes user and attempt, includes a UUIDv7 decision ID and a fresh validity deadline. The policy is evaluated against server receive time rather than a caller-controlled attempt time.

The gateway must derive the address from the authenticated connection or its explicitly trusted proxy chain. Arbitrary `X-Forwarded-For` values are not trusted. IPv4 requires four decimal octets; IPv6 is normalized before counting. Names, port suffixes, address lists, zone identifiers, bracket notation and IPv4-mapped IPv6 are rejected. Mapped addresses must be normalized to IPv4 by the trusted gateway, preserving IPv4 CIDR checks and rate counting. Unspecified (`0.0.0.0`, `::`), multicast and limited-broadcast addresses are rejected because they can never be a connection's peer. Private, loopback and local IPv6 literals are accepted so local infrastructure can use the same contract; deployments may explicitly block networks as needed.

This API is invoked after Auth's password check. Its counters therefore count assessed authentication attempts, not every failed password submission. Auth and the gateway remain responsible for pre-password brute-force and request-volume limits. Network limits count each IPv4 address and each IPv6 `/64`, so rotating addresses inside one IPv6 allocation does not reset them. Raw network limits are deliberately higher than per-user limits for shared corporate NATs. The distinct-account fan-out limit sits between them: many different customers with valid passwords from one network signal credential stuffing, while one busy customer behind a NAT does not. Configure thresholds to match the deployment's expected traffic, for example large offices behind one address.

Error statuses carry a `google.rpc.ErrorInfo` reason in domain `obs.antifraud.v1`:

| Status | Reason | Meaning |
| --- | --- | --- |
| `INVALID_ARGUMENT` | `INVALID_REQUEST` | Malformed field or stale/future `attempted_at` |
| `ALREADY_EXISTS` | `IDEMPOTENCY_CONFLICT` | Key already bound to different content |
| `ALREADY_EXISTS` | `ATTEMPT_ALREADY_ASSESSED` | Attempt already assessed under another key |
| `FAILED_PRECONDITION` | `RISK_DECISION_EXPIRED` | Replayed decision expired; start a new attempt |
| `UNAVAILABLE` | `RISK_STORE_UNAVAILABLE` | Database or transaction failure; never an implicit `ALLOW` |
| `UNAUTHENTICATED` / `PERMISSION_DENIED` | `WORKLOAD_REQUIRED` / `WORKLOAD_ACCESS_DENIED` | Missing or unauthorized workload identity |

`reason_code` values may be added over time (for example `RISK_CONTROL_DENIED` for blocks). Auth must act on `decision` and treat an unknown reason as opaque.

## Authentication outcomes

After each second-factor verification Auth reports `SECOND_FACTOR_VERIFIED`, `SECOND_FACTOR_REJECTED` (wrong proof, attempt continues) or `SECOND_FACTOR_EXHAUSTED`. Expired or reused challenges are not reported. The report names the decision, user and attempt; all three must match a decision issued to the same caller, otherwise `NOT_FOUND` / `DECISION_NOT_FOUND`. `occurred_at` may not precede the decision or lie in the future (5-second skew allowed), but it may arrive hours later. The report is idempotent per caller and `idempotency_key`; other content under the same key → `ALREADY_EXISTS` / `IDEMPOTENCY_CONFLICT`.

Deliver reports through an outbox, as Auth does (`auth.risk_event_outbox`, `AUTH_RISK_EVENTS_DISPATCH_*`). A lost report weakens protection, and a failed delivery must never fail a login. When the response carries `protection_block_id`, the account is now blocked: the customer's next login is denied until an operator lifts the block.

# Security event sources

Auth, MFA and Profile call `obs.antifraud.v1.SecurityEventService/RecordSecurityEvent`; list their SPIFFE URIs in `FRAUD_EVENT_SOURCES`.

| Producer | Event | When |
| --- | --- | --- |
| Auth | `CREDENTIAL_SET` | Activation sets the password |
| Auth | `IDENTITY_BLOCKED`, `IDENTITY_UNBLOCKED` | The bank changes identity status |
| MFA | `SECOND_FACTOR_ENROLLED` | A TOTP factor is confirmed |
| Profile | `CONTACT_CHANGED` | Phone or email changes; `new_phone` set when the phone itself changed |

Each producer writes the event to its own outbox table in the transaction that makes the change and delivers it at least once.
- `event_id` is the outbox row's UUIDv7, so redelivery is recognized.
- Events up to 30 days late are accepted; older ones are `INVALID_ARGUMENT` and the producer parks them.
- A reused `event_id` with different content is `ALREADY_EXISTS`.
- Dispatchers retry `UNAVAILABLE` and other transient codes with exponential backoff, capped at 10 minutes. They park `INVALID_ARGUMENT`, `NOT_FOUND` and `ALREADY_EXISTS` as failed with the gRPC code.
- `PERMISSION_DENIED` is retried, because it usually means `FRAUD_EVENT_SOURCES` is missing an entry.

Sensitive events — all except `IDENTITY_BLOCKED` — make a first payment to a new beneficiary within `FRAUD_PAYMENT_SECURITY_CHANGE_WINDOW` a hold. A `new_phone` on a phone watchlist blocks the customer automatically.

# Operator integration

Backoffice (or another operator workload) calls `obs.antifraud.v1.RiskControlService` with its own mTLS certificate. Set `FRAUD_OPERATORS` to its exact SPIFFE URI; the lists for Auth and operators are separate, and neither can call the other's methods. The workload must authenticate and authorize the employee before asserting `employee_id`; anti-fraud records it as attribution only.

| RPC | Behavior |
| --- | --- |
| `PlaceBlock` | Customer (`user_id`), network (canonical CIDR, at most IPv4 `/16` / IPv6 `/32`) or watchlist `counterparty` (account, tax ID, phone or card; check digits verified). Effect `STEP_UP` or `DENY`, `expires_at` within 90 days, and a `case_reference` identifier. Idempotent per workload and `idempotency_key`; other content under the same key → `ALREADY_EXISTS` / `IDEMPOTENCY_CONFLICT`. |
| `LiftBlock` | Ends an active block, operator or automatic, and records the employee and case. Lifting a lifted or expired block returns it unchanged; an unknown ID → `NOT_FOUND` / `BLOCK_NOT_FOUND`. |
| `ListBlocks` | Newest first, active only unless `include_inactive`. Optional filters: `user_id`; `client_ip` for network blocks covering an address; or `counterparty`, matched by fingerprint, so any spelling of the same number finds it. `page_size` 1–100 (default 50), opaque `page_token`. Automatic blocks carry `placed_by_policy` instead of `placed_by_employee_id`; counterparties come back only as masked hints. |
| `ListPaymentReviews` | Held payments by assessment ID, oldest (most urgent) first; pending only unless `include_closed`. Includes every rule that fired. |
| `ResolvePaymentReview` | `RELEASE` (label must be `LEGITIMATE`) or `REJECT` a pending hold. The identical repeat returns the review; otherwise a closed or expired review → `FAILED_PRECONDITION` / `REVIEW_NOT_PENDING`. `CONFIRMED_FRAUD` watchlists the beneficiary account for 90 days. |
| `LabelAuthenticationDecision` | Appends an analyst label to a login decision; unknown decision → `NOT_FOUND` / `ASSESSMENT_NOT_FOUND`. |

Status in responses is evaluated at response time: `ACTIVE`, `EXPIRED` or `LIFTED`. A block applies to assessments committed after it. Invalid input → `INVALID_ARGUMENT` / `INVALID_REQUEST`.

Use operator blocks for incidents: a confirmed account takeover, or a network attacking right now. Use reviewed deployment configuration (`FRAUD_BLOCKED_CIDRS`) for broad, long-lived network policy.

# Payment integration

See [Payment integration](payment-integration.md).

# Persistence and retention

Each row stores:
- decision, user and attempt IDs, caller and idempotency key
- a SHA-256 fingerprint of the canonical request
- the normalized IP and its velocity network
- receive time and expiry
- decision, reason code and the required assurance policy for step-up
- every rule signal that fired (`signals`)
- the policy revision that decided it

Replays are rebuilt from these columns; no serialized wire response is stored. Assessments also store the IDs of applied operator blocks and, when shadow rules run, their signals and the would-be decision. Raw device-reference and user-agent signals are not persisted or logged. Rows written before the V2 migration carry no signals and the revision `legacy-v1`.

`anti_fraud.risk_blocks` keeps every operator block, including lifted and expired ones, with the placing and lifting workload, employee and case. Retain it at least as long as the assessments that reference it in `applied_blocks`. Risk errors do not disclose raw signals, rule configuration or SQL errors.

Rows serve both the sliding-window counter and decision/idempotency audit. Database access therefore requires the same treatment as other authentication records. Retention is an operator-owned policy, not infinite storage: provision a controlled purge job after choosing the required audit period. Keep at least the configured window plus the maximum decision lifetime; a suggested initial operational audit period is 30 days, subject to the project's actual retention requirements. Purging must use `received_at`, run in bounded batches and must not delete rows still inside the rate window. Example batch for a 30-day operational retention:

```sql
DELETE FROM anti_fraud.authentication_assessments
WHERE decision_id IN (
  SELECT decision_id
  FROM anti_fraud.authentication_assessments
  WHERE received_at < CURRENT_TIMESTAMP - INTERVAL '30 days'
  ORDER BY received_at
  LIMIT 1000
);
```

No credentials or personal data should be included in the idempotency key. If old records are removed, retrying an old request still fails timestamp freshness; clients must generate a fresh attempt for a new login.

The other tables follow the same rule:
- `authentication_outcomes` and `security_events` feed protection and payment rules. Keep them at least as long as the longest window that reads them: 24 h for failures, 72 h for security changes.
- `payment_assessments` is payment history (180 days by default) and the review audit.
- `assessment_labels` is ground truth worth keeping as long as the decisions it labels.
- `risk_blocks` must outlive every assessment that references it.

None of them holds a raw account, tax ID, phone or card. Losing `FRAUD_IDENTIFIER_KEY` makes stored fingerprints useless, so keep it with the other long-lived secrets.

This phase provides deterministic authentication risk rules with a persisted audit trail. Extending the policy needs a versioned, reviewed configuration and matching Auth/MFA assurance semantics; an arbitrary policy string supplied by a caller cannot bypass MFA.
