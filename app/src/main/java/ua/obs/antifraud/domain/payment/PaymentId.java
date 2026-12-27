package ua.obs.antifraud.domain.payment;

import java.util.UUID;
import ua.obs.antifraud.domain.CanonicalUuid;

public record PaymentId(UUID value) {
    public PaymentId {
        CanonicalUuid.require(value, "payment");
    }

    public static PaymentId parse(String value) {
        return new PaymentId(CanonicalUuid.parse(value, "payment"));
    }

    @Override public String toString() {
        return value.toString();
    }
}
