package ua.obs.antifraud.domain.block;

import java.time.Instant;
import ua.obs.antifraud.domain.InvalidValue;

/** The audit record of an operator ending a block early. */
public record BlockLift(Actor by, Instant at, CaseReference caseReference) {
    public BlockLift {
        if (by == null || at == null || caseReference == null) throw new InvalidValue("block lift");
    }
}
