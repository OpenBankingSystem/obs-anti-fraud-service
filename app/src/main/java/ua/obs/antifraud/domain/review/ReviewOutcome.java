package ua.obs.antifraud.domain.review;

public enum ReviewOutcome {
    /** The payment may leave the bank. */
    RELEASE,
    /** The payment is stopped for good. */
    REJECT
}
