package ua.obs.antifraud.domain.payment;

import java.util.UUID;
import ua.obs.antifraud.domain.Uuid7;

public record PaymentAssessmentId(UUID value) {
    public PaymentAssessmentId {
        Uuid7.require(value, "payment assessment");
    }

    public static PaymentAssessmentId parse(String value) {
        return new PaymentAssessmentId(Uuid7.parse(value, "payment assessment"));
    }

    @Override public String toString() {
        return value.toString();
    }
}
