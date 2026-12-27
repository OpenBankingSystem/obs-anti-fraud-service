package ua.obs.antifraud.domain.payment;

/** The coarse reason the payment service sees; the precise signals stay with analysts. */
public enum PaymentReason {
    BASELINE_RISK_ACCEPTED(PaymentDecision.ALLOW),
    PAYMENT_REVIEW_REQUIRED(PaymentDecision.HOLD),
    RISK_CONTROL_DENIED(PaymentDecision.DENY),
    PAYMENT_RISK_DENIED(PaymentDecision.DENY);

    private final PaymentDecision decision;

    PaymentReason(PaymentDecision decision) {
        this.decision = decision;
    }

    public PaymentDecision decision() {
        return decision;
    }
}
