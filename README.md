# OBS Anti-fraud Service

Java 25 / Spring Boot 4.0.11 service for login and payment risk decisions. `api` exports the gRPC contracts; `app` runs the PostgreSQL-backed policies behind an mTLS server. It does not read another service's database.

| gRPC service | Called by | Purpose |
| --- | --- | --- |
| `AuthenticationRiskService` | Auth (`FRAUD_RISK_CALLERS`) | `ALLOW` / `STEP_UP` / `DENY` for a login attempt, and what happened afterwards |
| `PaymentRiskService` | Payment (`FRAUD_PAYMENT_CALLERS`) | `ALLOW` / `HOLD` / `DENY` for a signed payment; status of held payments |
| `SecurityEventService` | Auth, MFA, Profile (`FRAUD_EVENT_SOURCES`) | Password set, new factor, contact change, block/unblock |
| `RiskControlService` | Backoffice (`FRAUD_OPERATORS`) | Blocks and watchlists, the review queue for held payments, labels |

Every policy is deterministic and explainable. Rules can only escalate a decision. Every rule that fired is recorded for audit, and every decision records the revision of the policy that made it. Callers see only coarse reason codes. Device references and user agents are untrusted: they never lower risk and are never stored. `ALLOW` replaces neither password verification nor MFA.

The code follows a hexagonal, domain-driven layout. See [Domain model](docs/domain-model.md) for the language, aggregates, rules and layer boundaries.

## Login risk

Rules run in this order; the most severe outcome wins. Counts include the current attempt and use a sliding window over server receive time.

| Rule | Detects | Step-up / deny (default) |
| --- | --- | --- |
| Blocked network | Client address inside a CIDR from deployment configuration | Always deny |
| Block | Active operator or automatic block on the customer or the network | The block's effect |
| User velocity | Many attempts for one customer, from any network | 3 / 10 |
| Network velocity | Many attempts from one network, for any customers | 10 / 50 |
| Network account fan-out | Many *distinct* customers passing the password check from one network (credential stuffing) | 5 / 30 |

A *network* is the IPv4 address itself, or the IPv6 `/64` that contains it: a subscriber rotates freely inside a `/64`, so per-address limits would be no limit at all. Fan-out catches stuffing that stays below raw volume limits. The window is 10 minutes and a decision lives 5 minutes. The only recognized assurance policy is `customer-login-mfa-v1`.

**Feedback.** Auth reports what followed each decision (`ReportAuthenticationOutcome`): second factor verified, rejected or exhausted. When a customer's password works but the second factor fails on 3 separate attempts within 24 hours, with no success in between, the service places an **automatic 24-hour block**. A correct password with a failing second factor means someone else probably holds the password. Operators see the block next to their own and lift it once the customer is verified.

## Payment risk

`AssessPaymentRisk` is called once per payment revision, before the payment leaves the bank.

| Rule | Detects | Decision |
| --- | --- | --- |
| Block | Block on the submitter, the beneficiary account or the beneficiary tax ID | Hold for `STEP_UP`, deny for `DENY` |
| New beneficiary after security change | First payment to an account within 72 h of a password, factor, contact or status change | Hold |
| New beneficiary after risky login | First payment to an account while any submitter login in the last 12 h needed step-up or was denied | Hold |
| Amount anomaly | More than 5× the client's largest payment in that currency, given at least 5 earlier payments | Hold |
| Beneficiary fan-out | Many first payments to new accounts within 24 h (mule spreading) | Hold at 5, deny at 20 |

Beneficiary and amount history comes from allowed or analyst-released assessments. This history does not confirm bank execution. A *new beneficiary* alone is not a reason to stop a payment. A **hold** is reviewed by an analyst before its 24-hour deadline. If nobody resolves it in time, it **expires as a rejection**, so a hold never turns into a release by itself. The payment service polls `GetPaymentRiskAssessment` for holds. A `CLEARED` or `RELEASED` decision permits queueing. Just before dispatch, `CheckPaymentDispatch` checks the signed content against that assessment and rechecks live blocks and security signals. Each call is audited without creating a second assessment. See [Payment integration](docs/payment-integration.md).

## Blocks and watchlists

`RiskControlService` places, lifts and lists blocks.
- **Subjects:** one customer, one network, or one counterparty identifier: an account (IBAN or other), tax ID (EDRPOU, ID card, RNOKPP), phone or card.
- **Effects:** `STEP_UP` requires step-up at login and holds payments; `DENY` denies both.

Guardrails are enforced in the domain and again by database constraints:
- Every block expires within 90 days.
- Network blocks are at most IPv4 `/16` or IPv6 `/32` wide.
- `case_reference` is an identifier such as `FRAUD-2026-0142`, never free text.
- Every call carries the acting `employee_id`.
- Watchlist entries are checked strictly: IBAN mod-97, EDRPOU and RNOKPP check digits, card Luhn. A typo would otherwise silently never match.

**Identifiers are never stored.** The service keeps only an HMAC-SHA256 fingerprint keyed by `FRAUD_IDENTIFIER_KEY`, plus a masked hint such as `UA…6001`. The same applies to beneficiary accounts in payment history and to new phones in contact-change events. A plain hash would not protect them: accounts and phone numbers are small enough to enumerate.

The service also places blocks on its own (`placed_by_policy`). They expire like any other block and operators lift them the same way:

| Trigger | Block |
| --- | --- |
| `SECOND_FACTOR_FAILURES` | Customer, `DENY`, 24 h |
| `WATCHLISTED_CONTACT` — a contact phone changed to a watchlisted number | Customer, the watchlist entry's effect, 7 days |
| `CONFIRMED_FRAUD` — an analyst confirmed fraud on a held payment | Beneficiary account, `DENY`, 90 days, for every client |

Blocks are never edited or deleted. Lifting records who lifted the block, when, and under which case.

## Review queue and labels

`ListPaymentReviews` returns held payments, most urgent first, with every rule that fired and beneficiary hints. `ResolvePaymentReview` releases or rejects a hold with a label:
- `RELEASE` requires `LEGITIMATE`;
- `CONFIRMED_FRAUD` also watchlists the beneficiary;
- repeating the identical resolution is harmless.

`LabelAuthenticationDecision` labels login decisions. Labels are appended to `assessment_labels` and never edited. They are the ground truth for tuning thresholds. Backoffice exposes all of this to the `SECURITY` role at `/api/backoffice/v1/fraud`.

## Shadow rules

Shadow rules run on every decision and record what they would have demanded and the decision that would have resulted (`shadow_signals`, `shadow_decision`). They never change a response.
- Login: `FRAUD_SHADOW_RULES` takes rules out of enforcement. Candidate thresholds (`FRAUD_SHADOW_USER_*`, `FRAUD_SHADOW_IP_*`, `FRAUD_SHADOW_NETWORK_ACCOUNT_*`) and a candidate blocklist (`FRAUD_SHADOW_BLOCKED_CIDRS`) run next to the enforced ones; in the would-be decision each candidate replaces the rule it challenges.
- Payments: `FRAUD_PAYMENT_SHADOW_RULES` takes payment rules out of enforcement, e.g. to roll out `BENEFICIARY_FAN_OUT` safely.
- Blocks are never shadowed: configuration must not silently disarm a deliberate human decision.

```sql
SELECT decision, shadow_decision, count(*) FROM anti_fraud.payment_assessments
 WHERE policy_revision = '<revision from the startup log>' GROUP BY 1, 2;
```

## Guarantees

- **Decisions are history.** Every decision, denials included, is persisted and becomes velocity or payment history.
- **Overlapping requests serialize.** PostgreSQL advisory locks on key, attempt, user, network and client serialize them across replicas, in a fixed global order so they cannot deadlock.
- **Bounded work.** History queries stop at the highest threshold in play, so an attacker cannot make one request do unbounded work.
- **Idempotent.** Identical retries replay the original result without recounting. A key reused for different content fails. One login attempt and one payment revision each get exactly one decision.
- **Fail-safe.** Decisions are never refreshed after they expire, and a store outage returns `UNAVAILABLE`, never an implicit allow.
- **Strict startup.** Invalid configuration (unknown assurance policies, non-canonical CIDRs, inconsistent thresholds or durations, a missing or short identifier key) fails startup.

## Build and verification

Use SunJSSE with `X25519MLKEM768` (tested on Temurin 25.0.5.1). The [shared TLS 1.3 policy](../obs-tls/README.md) rejects classical key exchange. Before building with Maven directly, run `mvn -f ../obs-tls/pom.xml install`.

Java 25, Maven and a running Docker daemon are required:

```bash
bash scripts/verify.sh
```

Domain tests run without Spring or a database: rule combination, thresholds, replay, fingerprints, check digits, review states. An architecture test fails the build if the domain or application layers depend on Spring, gRPC, protobuf, JDBC or outer layers. Integration tests use PostgreSQL 18 and real mTLS and cover:
- every login and payment rule on its own, including IPv6 `/64` rotation and credential stuffing;
- concurrency and idempotency;
- velocity and history SQL;
- blocks, watchlists and automatic protection;
- the review lifecycle including expiry;
- shadow rules and workload separation.

## Runtime

Required configuration:

```text
FRAUD_DB_URL=jdbc:postgresql://localhost:5438/obs_fraud
FRAUD_DB_USERNAME=obs_fraud
FRAUD_DB_PASSWORD=<secret>
FRAUD_TLS_CERTIFICATE=/absolute/path/fraud.crt
FRAUD_TLS_PRIVATE_KEY=/absolute/path/fraud.key
FRAUD_TLS_CA=/absolute/path/ca.crt
FRAUD_IDENTIFIER_KEY=<base64, at least 32 random bytes; keep it stable>
FRAUD_RISK_CALLERS=spiffe://obs.local/auth
```

Access lists are separate, and an empty list disables its methods:
- `FRAUD_RISK_CALLERS` — login decisions and outcomes;
- `FRAUD_PAYMENT_CALLERS` — payment risk;
- `FRAUD_EVENT_SOURCES` — security events;
- `FRAUD_OPERATORS` — risk controls.

gRPC defaults to `9096`, health HTTP to `8086`. Certificates must have exactly one SPIFFE URI SAN. No plaintext endpoint, reflection or health gRPC is exposed; HTTP serves only the health probes.

Changing `FRAUD_IDENTIFIER_KEY` changes every fingerprint: existing watchlist entries and beneficiary history stop matching. Rotation therefore means re-entering watchlists.

Optional configuration:

| Variable | Default | Meaning |
| --- | --- | --- |
| `FRAUD_GRPC_PORT`, `FRAUD_HTTP_PORT` | 9096, 8086 | Listener ports |
| `FRAUD_BLOCKED_CIDRS` | — | Canonical CIDRs, always denied at login |
| `FRAUD_WINDOW`, `FRAUD_DECISION_LIFETIME` | 10m, 5m | Login window (30 s–24 h), decision validity (30 s–5 min) |
| `FRAUD_USER_*`, `FRAUD_IP_*`, `FRAUD_NETWORK_ACCOUNT_*` `_STEP_UP_THRESHOLD` / `_DENY_THRESHOLD` | 3/10, 10/50, 5/30 | Login velocity |
| `FRAUD_STEP_UP_POLICY` | `customer-login-mfa-v1` | Assurance policy returned with `STEP_UP` |
| `FRAUD_SHADOW_RULES`, `FRAUD_SHADOW_*_THRESHOLD`, `FRAUD_SHADOW_BLOCKED_CIDRS` | — | Login shadow rules and candidates |
| `FRAUD_SECOND_FACTOR_FAILURE_WINDOW`, `FRAUD_SECOND_FACTOR_FAILED_ATTEMPTS` | 24h, 3 | When failing second factors count as compromise |
| `FRAUD_COMPROMISE_BLOCK_DURATION`, `FRAUD_WATCHLISTED_CONTACT_BLOCK_DURATION`, `FRAUD_CONFIRMED_FRAUD_BLOCK_DURATION` | 24h, 7d, 90d | Automatic block lifetimes |
| `FRAUD_PAYMENT_LOOKBACK` | 180d | Payment history considered |
| `FRAUD_PAYMENT_SECURITY_CHANGE_WINDOW`, `FRAUD_PAYMENT_RISKY_LOGIN_WINDOW` | 72h, 12h | How long a change or a risky login taints new beneficiaries |
| `FRAUD_PAYMENT_AMOUNT_MULTIPLIER`, `FRAUD_PAYMENT_MINIMUM_HISTORY` | 5, 5 | Amount anomaly |
| `FRAUD_PAYMENT_FAN_OUT_WINDOW`, `FRAUD_PAYMENT_FAN_OUT_HOLD`, `FRAUD_PAYMENT_FAN_OUT_DENY` | 24h, 5, 20 | Beneficiary fan-out |
| `FRAUD_PAYMENT_REVIEW_DEADLINE` | 24h | Hold review deadline (15 min–7 days) |
| `FRAUD_PAYMENT_SHADOW_RULES` | — | Payment rules to run in shadow only |

At startup the service logs both policy revisions and their settings, but never blocked networks. Micrometer counters (`antifraud.assessments`, `antifraud.payments`, `antifraud.signals`, `antifraud.payment.signals`, the `*.shadow.*` variants, `antifraud.blocks`, `antifraud.protection.blocks`, `antifraud.reviews`, `antifraud.authentication.outcomes`, `antifraud.security.events`, `antifraud.rejections`) carry no customer, address, account or device data. Operator and automatic actions are logged at INFO with IDs, effect, subject kind and case, never the subject itself.

```bash
SPRING_PROFILES_ACTIVE=dev java -jar app/target/obs-anti-fraud-app-0.1.0-SNAPSHOT.jar
```

Build the container from the parent `banking` directory:

```bash
docker build -f obs-anti-fraud-service/Dockerfile -t obs-anti-fraud-service:local .
```

See [Auth, event source and retention notes](docs/integration.md) and [Payment integration](docs/payment-integration.md). Behavioral scoring and model training are outside this service's scope; the labels are what they would need first.

## Центральний аудит

Локальний пакет `ua.obs.antifraud.audit` формує `AuditEvent` з контракту `obs-audit-api`. Реальна зміна й запис `anti_fraud.audit_outbox` виконуються в одній транзакції власної БД; replay/no-op не створює нового факту. Відмови бізнес-методів після rollback та відхилені запити на явно визначені mutation endpoints записуються окремо. Звичайні reads не покриваються. Дані повідомлень, документів, секрети й токени не серіалізуються.

Вбудований Kafka relay доставляє raw protobuf JSON до `obs.audit.events.v1` з `acks=all`, idempotence, lease/fencing, повтором незмінного event ID та порядком pending rows одного ключа. Доставка at-least-once; consumer дедуплікує event ID. Спочатку розгорнути сумісний audit consumer, включно з підтримкою ANONYMOUS, і topic/producer ACL, потім цей сервіс.

- `OBS_AUDIT_RELAY_ENABLED` (типово `true`) керує relay; `false` зупиняє доставку, але outbox продовжує накопичуватися.
- `OBS_AUDIT_POLL_INTERVAL_MS` (1000), `OBS_AUDIT_BATCH_SIZE` (100), `OBS_AUDIT_PUBLISH_TIMEOUT_MS` (10000) задають межі relay.
- Kafka bootstrap: `OBS_AUDIT_KAFKA_BOOTSTRAP_SERVERS` (типово `kafka:9092`). TLS/SASL налаштовуються стандартними `spring.kafka` properties.
- Контролювати pending backlog/oldest row та карантин consumer; недоступність самої БД може унеможливити запис відмови й залишає bounded operational error у журналі.

Docker build context — батьківська директорія `banking`; Dockerfile збирає локальний audit API перед сервісом. `scripts/verify.sh` також встановлює API перед перевірками.
