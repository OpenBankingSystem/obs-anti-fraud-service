# Payment integration

Implemented in obs-payment-service since 2026-12-26 (`PaymentRisk`, `PaymentRiskReviews`, `PaymentRiskReviewer`). Customers get neutral codes `SECURITY_REVIEW_DECLINED` / `SECURITY_REVIEW_EXPIRED` instead of the `FRAUD_*` codes named below. The check digits in the last section are not implemented there yet.

A signed payment must not leave the bank before anti-fraud has decided about it. The contract is `obs.antifraud.v1.PaymentRiskService`. Allow the payment service's SPIFFE URI in `FRAUD_PAYMENT_CALLERS`.

## Where it fits

Today the payment service moves `AUTHORIZED → QUEUED` in `submit`, then the dispatcher sends `QUEUED` payments to the bank. The risk check belongs inside `submit`, after the content hash check and before the payment is queued. It adds one state:

```text
AUTHORIZED ──submit──► assess ─┬─ CLEARED ─────────────► QUEUED ──► bank
                               ├─ PENDING_REVIEW ──────► UNDER_REVIEW ─┬─ RELEASED ─► QUEUED
                               │                                       ├─ REJECTED / EXPIRED ─► REJECTED
                               │                                       └─ customer cancels ─► CANCELLED
                               ├─ REJECTED ────────────► REJECTED (failure code FRAUD_RISK_DENIED)
                               └─ UNAVAILABLE / timeout ► stays AUTHORIZED, 503 to the user, retry later
```

1. **Assess in `submit`**, inside the existing transaction and lock, with a short deadline (1–2 s).

   | Request field | Value |
   | --- | --- |
   | `idempotency_key` | `payment:<paymentId>:<revision>`: deterministic, so a retried submit replays the same decision instead of failing |
   | `client_id`, `user_id` | `actor.clientId()`, `actor.userId()`: the company and the submitting customer |
   | `payment_id`, `payment_revision`, `content_hash` | The payment being sent |
   | `requested_at` | Server time of the submit, at most 60 s old when it arrives. Not part of the idempotency comparison |
   | `amount_minor`, `currency`, `payment_type` | From `PaymentData`; currency alpha or numeric |
   | `beneficiary_account`, `beneficiary_tax_id` | `beneficiary.account`, `beneficiary.taxId`; omit when absent (own-account transfers) |

2. **Act on `status`, not on `decision`.** `CLEARED` and `RELEASED` are the only statuses that allow sending. Persist `assessment_id` on the payment for `PENDING_REVIEW`.
3. **Resolve holds with a scheduled job.** Poll `GetPaymentRiskAssessment` for `UNDER_REVIEW` payments, every 30 s for example:
   - `RELEASED`: queue the payment as `submit` would.
   - `REJECTED` or `EXPIRED`: reject with `FRAUD_REVIEW_REJECTED` / `FRAUD_REVIEW_EXPIRED`.
   - `PENDING_REVIEW`: do nothing.

   Polling keeps the payment service the only writer of payment state, and anti-fraud stays without outbound calls.
4. **Allow `cancel` from `UNDER_REVIEW`.** The analyst's later decision is then simply ignored.
5. **Never fail open.** `UNAVAILABLE`, `DEADLINE_EXCEEDED`, `UNSPECIFIED` or an unknown status means "do not send". `ALREADY_EXISTS` / `PAYMENT_REVISION_ALREADY_ASSESSED` means another key was used for the same revision; fetch that assessment rather than inventing a decision.
6. **History, statuses and failure codes** follow the payment service's existing audit (`PaymentHistoryEntity`). Show the customer a neutral message for holds and denials; detection details stay with analysts.

`reason_code` is coarse (`BASELINE_RISK_ACCEPTED`, `PAYMENT_REVIEW_REQUIRED`, `RISK_CONTROL_DENIED`, `PAYMENT_RISK_DENIED`) and may gain values. Analysts see the precise signals in Backoffice.

## Identifier validation in the payment service

Anti-fraud parses beneficiary identifiers for format only: rejecting a malformed payment is validation, not a risk decision. The payment service already verifies Ukrainian IBAN check digits and the bank code. Its tax ID check is format-only (`[0-9]{8,10}`). Add the check digits:

| Length | Identifier | Check |
| --- | --- | --- |
| 8 | EDRPOU | Weights 1–7, or 7,1–6 for codes 30000000–60000000; sum mod 11; if 10, repeat with weights +2; if 10 again, 0 |
| 9 | ID card number | No check digit |
| 10 | RNOKPP | `(−1·d1 + 5·d2 + 7·d3 + 9·d4 + 4·d5 + 6·d6 + 10·d7 + 5·d8 + 7·d9) mod 11 mod 10 = d10`; `0000000000` (customers who refused an RNOKPP) passes |

`CounterpartyIdentifier.validEdrpou` / `validRnokpp` in this service implement both. They are tested against real public codes: PrivatBank `14360570`, Oschadbank `00032129`, Ukrzaliznytsia `40075815`, Naftogaz `20077720`, NBU `00032106`.
