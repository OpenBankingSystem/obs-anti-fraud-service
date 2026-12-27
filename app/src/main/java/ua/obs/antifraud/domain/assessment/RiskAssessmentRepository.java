package ua.obs.antifraud.domain.assessment;

import java.time.Instant;
import java.util.Optional;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.attempt.AttemptId;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.policy.RiskDecision;

public interface RiskAssessmentRepository {
    Optional<RiskAssessment> findByIdempotencyKey(WorkloadIdentity caller, IdempotencyKey key);

    boolean existsForAttempt(WorkloadIdentity caller, AttemptId attempt);

    void add(RiskAssessment assessment);

    Optional<RiskAssessment> findById(DecisionId id);

    /**
     * The most severe decision for any login of the user received after {@code since}, from any caller. The
     * payment service cannot say which session a payment came from, so one risky login taints them all.
     */
    Optional<RiskDecision> riskiestDecisionSince(UserId user, Instant since);
}
