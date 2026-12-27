package ua.obs.antifraud.domain.review;

/** A review action that the review lifecycle refuses. */
public abstract sealed class ReviewRejected extends RuntimeException {
    private final String code;

    private ReviewRejected(String code, String message) {
        super(message, null, false, false);
        this.code = code;
    }

    public String code() {
        return code;
    }

    public static final class NotFound extends ReviewRejected {
        public NotFound() {
            super("ASSESSMENT_NOT_FOUND", "Assessment not found");
        }
    }

    /** Only a hold that is still pending can be resolved; released, rejected and expired holds are final. */
    public static final class NotPending extends ReviewRejected {
        public NotPending() {
            super("REVIEW_NOT_PENDING", "Review is not pending");
        }
    }
}
