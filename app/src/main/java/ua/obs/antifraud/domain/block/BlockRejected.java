package ua.obs.antifraud.domain.block;

/** A well-formed operator request that the block lifecycle refuses. */
public abstract sealed class BlockRejected extends RuntimeException {
    private final String code;

    private BlockRejected(String code, String message) {
        super(message, null, false, false);
        this.code = code;
    }

    public String code() {
        return code;
    }

    /** The idempotency key already placed a different block. */
    public static final class IdempotencyConflict extends BlockRejected {
        public IdempotencyConflict() {
            super("IDEMPOTENCY_CONFLICT", "Request key is already bound");
        }
    }

    public static final class NotFound extends BlockRejected {
        public NotFound() {
            super("BLOCK_NOT_FOUND", "Block not found");
        }
    }
}
