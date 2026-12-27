package ua.obs.antifraud.domain.assessment;

import java.util.UUID;
import ua.obs.antifraud.domain.Uuid7;

public record DecisionId(UUID value) {
    public DecisionId {
        Uuid7.require(value, "decision");
    }

    public static DecisionId parse(String value) {
        return new DecisionId(Uuid7.parse(value, "decision"));
    }

    @Override public String toString() {
        return value.toString();
    }
}
