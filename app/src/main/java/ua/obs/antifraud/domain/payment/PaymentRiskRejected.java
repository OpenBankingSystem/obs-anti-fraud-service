package ua.obs.antifraud.domain.payment;

/** A well-formed payment assessment request the lifecycle refuses. */
public abstract sealed class PaymentRiskRejected extends RuntimeException {
    private final String code;

    private PaymentRiskRejected(String code, String message) {
        super(message, null, false, false);
        this.code = code;
    }

    public String code() {
        return code;
    }

    public static final class IdempotencyConflict extends PaymentRiskRejected {
        public IdempotencyConflict() {
            super("IDEMPOTENCY_CONFLICT", "Request key is already bound");
        }
    }

    /** This payment revision was already assessed under another key: one revision, one decision. */
    public static final class RevisionAlreadyAssessed extends PaymentRiskRejected {
        public RevisionAlreadyAssessed() {
            super("PAYMENT_REVISION_ALREADY_ASSESSED", "Payment revision is already assessed");
        }
    }

    public static final class StaleInstruction extends PaymentRiskRejected {
        public StaleInstruction() {
            super("INSTRUCTION_NOT_FRESH", "Payment request time is outside the accepted window");
        }
    }

    public static final class NotFound extends PaymentRiskRejected {
        public NotFound() {
            super("ASSESSMENT_NOT_FOUND", "Assessment not found");
        }
    }
}
