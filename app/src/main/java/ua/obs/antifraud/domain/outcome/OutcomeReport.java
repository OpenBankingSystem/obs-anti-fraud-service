package ua.obs.antifraud.domain.outcome;

import java.time.Instant;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.RequestFingerprint;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.assessment.DecisionId;
import ua.obs.antifraud.domain.attempt.AttemptId;
import ua.obs.antifraud.domain.attempt.UserId;

/** A caller's report of what followed one of its risk decisions. */
public record OutcomeReport(WorkloadIdentity caller, IdempotencyKey idempotencyKey, DecisionId decision, UserId user, AttemptId attempt,
        AuthenticationOutcomeType type, Instant occurredAt) {
    public OutcomeReport {
        if (caller == null || idempotencyKey == null || decision == null || user == null || attempt == null || type == null || occurredAt == null) {
            throw new InvalidValue("outcome report");
        }
    }

    public RequestFingerprint fingerprint() {
        return RequestFingerprint.of("obs.antifraud.authentication-outcome.v1", idempotencyKey.value(), decision.toString(), user.toString(),
                attempt.toString(), type.name(), occurredAt.getEpochSecond() + "." + occurredAt.getNano());
    }
}
