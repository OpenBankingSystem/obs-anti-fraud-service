package ua.obs.antifraud.domain.payment;

/** Ordered by severity. {@code HOLD} stops the payment until an analyst releases or rejects it. */
public enum PaymentDecision {
    ALLOW, HOLD, DENY;

    public PaymentDecision escalate(PaymentDecision other) {
        return other.compareTo(this) > 0 ? other : this;
    }
}
