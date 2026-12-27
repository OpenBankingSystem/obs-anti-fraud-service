package ua.obs.antifraud.domain.payment;

import ua.obs.antifraud.domain.InvalidValue;

public record PaymentSignal(PaymentSignalCode code, PaymentDecision outcome) {
    public PaymentSignal {
        if (code == null || outcome == null || outcome == PaymentDecision.ALLOW) throw new InvalidValue("payment signal");
    }
}
