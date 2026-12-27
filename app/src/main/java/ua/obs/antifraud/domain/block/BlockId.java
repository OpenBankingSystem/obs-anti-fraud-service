package ua.obs.antifraud.domain.block;

import java.util.UUID;
import ua.obs.antifraud.domain.Uuid7;

public record BlockId(UUID value) {
    public BlockId {
        Uuid7.require(value, "block");
    }

    public static BlockId parse(String value) {
        return new BlockId(Uuid7.parse(value, "block"));
    }

    @Override public String toString() {
        return value.toString();
    }
}
