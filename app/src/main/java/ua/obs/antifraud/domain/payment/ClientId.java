package ua.obs.antifraud.domain.payment;

import java.util.UUID;
import ua.obs.antifraud.domain.CanonicalUuid;

/** The corporate client (company) a payment is made from. */
public record ClientId(UUID value) {
    public ClientId {
        CanonicalUuid.require(value, "client");
    }

    public static ClientId parse(String value) {
        return new ClientId(CanonicalUuid.parse(value, "client"));
    }

    @Override public String toString() {
        return value.toString();
    }
}
