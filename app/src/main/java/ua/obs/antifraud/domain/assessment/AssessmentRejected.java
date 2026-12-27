package ua.obs.antifraud.domain.assessment;

/** A well-formed request that the assessment lifecycle refuses. Each case has a stable machine-readable code. */
public abstract sealed class AssessmentRejected extends RuntimeException {
    private final String code;

    private AssessmentRejected(String code, String message) {
        super(message, null, false, false);
        this.code = code;
    }

    public String code() {
        return code;
    }

    /** The idempotency key is already bound to different request content. */
    public static final class IdempotencyConflict extends AssessmentRejected {
        public IdempotencyConflict() {
            super("IDEMPOTENCY_CONFLICT", "Request key is already bound");
        }
    }

    /** The caller already received a decision for this attempt under another key. */
    public static final class AttemptAlreadyAssessed extends AssessmentRejected {
        public AttemptAlreadyAssessed() {
            super("ATTEMPT_ALREADY_ASSESSED", "Authentication attempt is already assessed");
        }
    }

    /** A replayed decision has expired. Decisions are never refreshed: a new login attempt is required. */
    public static final class DecisionExpired extends AssessmentRejected {
        public DecisionExpired() {
            super("RISK_DECISION_EXPIRED", "A new authentication attempt is required");
        }
    }

    /** The attempt time is outside the freshness window around the server clock. */
    public static final class StaleAttempt extends AssessmentRejected {
        public StaleAttempt() {
            super("ATTEMPT_NOT_FRESH", "Authentication attempt time is outside the accepted window");
        }
    }
}
