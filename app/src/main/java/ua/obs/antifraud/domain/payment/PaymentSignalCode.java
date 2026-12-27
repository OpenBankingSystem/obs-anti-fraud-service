package ua.obs.antifraud.domain.payment;

/** Identifies a payment rule and what it detected. */
public enum PaymentSignalCode {
    /** A block covers the submitter, the beneficiary account or the beneficiary tax identifier. */
    ACTIVE_BLOCK(PaymentReason.RISK_CONTROL_DENIED),
    /** First payment to this beneficiary shortly after the submitter's password, factor, contact or status changed. */
    NEW_BENEFICIARY_AFTER_SECURITY_CHANGE(PaymentReason.PAYMENT_RISK_DENIED),
    /** First payment to this beneficiary while one of the submitter's recent logins needed step-up or was denied. */
    NEW_BENEFICIARY_AFTER_RISKY_LOGIN(PaymentReason.PAYMENT_RISK_DENIED),
    /** Far larger than anything this client has paid in this currency. */
    AMOUNT_ANOMALY(PaymentReason.PAYMENT_RISK_DENIED),
    /** Many first payments to new beneficiaries in a short time: funds being spread to mule accounts. */
    BENEFICIARY_FAN_OUT(PaymentReason.PAYMENT_RISK_DENIED);

    private final PaymentReason denial;

    PaymentSignalCode(PaymentReason denial) {
        this.denial = denial;
    }

    public PaymentReason denial() {
        return denial;
    }
}
