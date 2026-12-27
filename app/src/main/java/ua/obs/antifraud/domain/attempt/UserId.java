package ua.obs.antifraud.domain.attempt;

import java.util.UUID;
import ua.obs.antifraud.domain.Uuid7;

/** Auth's identifier of the customer being authenticated. */
public record UserId(UUID value) {
    public UserId {
        Uuid7.require(value, "user");
    }

    public static UserId parse(String value) {
        return new UserId(Uuid7.parse(value, "user"));
    }

    @Override public String toString() {
        return value.toString();
    }
}
