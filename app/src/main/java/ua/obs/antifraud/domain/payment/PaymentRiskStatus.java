package ua.obs.antifraud.domain.payment;

/** Where a payment decision stands now. Only {@code CLEARED} and {@code RELEASED} let the payment leave. */
public enum PaymentRiskStatus {
    CLEARED, PENDING_REVIEW, RELEASED, REJECTED, EXPIRED;
}
