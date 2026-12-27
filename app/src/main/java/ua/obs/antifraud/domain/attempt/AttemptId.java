package ua.obs.antifraud.domain.attempt;

import java.util.UUID;
import ua.obs.antifraud.domain.Uuid7;

/** Auth's identifier of one login attempt; a decision is bound to exactly one attempt. */
public record AttemptId(UUID value) {
    public AttemptId {
        Uuid7.require(value, "authentication attempt");
    }

    public static AttemptId parse(String value) {
        return new AttemptId(Uuid7.parse(value, "authentication attempt"));
    }

    @Override public String toString() {
        return value.toString();
    }
}
