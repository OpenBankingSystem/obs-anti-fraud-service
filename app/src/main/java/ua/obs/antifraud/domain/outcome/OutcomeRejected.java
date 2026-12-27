package ua.obs.antifraud.domain.outcome;

/** A well-formed outcome report that cannot be accepted. */
public abstract sealed class OutcomeRejected extends RuntimeException {
    private final String code;

    private OutcomeRejected(String code, String message) {
        super(message, null, false, false);
        this.code = code;
    }

    public String code() {
        return code;
    }

    public static final class IdempotencyConflict extends OutcomeRejected {
        public IdempotencyConflict() {
            super("IDEMPOTENCY_CONFLICT", "Request key is already bound");
        }
    }

    /** No decision with this ID was issued to the caller, or it was issued for another user or attempt. */
    public static final class UnknownDecision extends OutcomeRejected {
        public UnknownDecision() {
            super("DECISION_NOT_FOUND", "No matching risk decision");
        }
    }

    /** The outcome claims to precede its own decision, or lies in the future. */
    public static final class ImplausibleTime extends OutcomeRejected {
        public ImplausibleTime() {
            super("IMPLAUSIBLE_OUTCOME_TIME", "Outcome time is outside the accepted range");
        }
    }
}
