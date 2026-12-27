package ua.obs.antifraud.domain.security;

public abstract sealed class SecurityEventRejected extends RuntimeException {
    private final String code;

    private SecurityEventRejected(String code, String message) {
        super(message, null, false, false);
        this.code = code;
    }

    public String code() {
        return code;
    }

    /** The producer reused an event ID for different content. */
    public static final class IdempotencyConflict extends SecurityEventRejected {
        public IdempotencyConflict() {
            super("IDEMPOTENCY_CONFLICT", "Event ID is already bound");
        }
    }
}
