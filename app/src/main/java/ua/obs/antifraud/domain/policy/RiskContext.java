package ua.obs.antifraud.domain.policy;

import java.time.Instant;
import java.util.List;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.attempt.AuthenticationAttempt;
import ua.obs.antifraud.domain.block.Block;

/** Everything the rules may look at for one attempt, as of the server receive time. */
public record RiskContext(AuthenticationAttempt attempt, Instant at, VelocitySnapshot velocity, List<Block> blocks) {
    public RiskContext {
        if (attempt == null || at == null || velocity == null || blocks == null) throw new InvalidValue("risk context");
        blocks = List.copyOf(blocks);
    }
}
