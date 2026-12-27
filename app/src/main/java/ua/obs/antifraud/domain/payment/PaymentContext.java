package ua.obs.antifraud.domain.payment;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.block.Block;
import ua.obs.antifraud.domain.block.BlockLookup;
import ua.obs.antifraud.domain.policy.RiskDecision;

/**
 * Everything the payment rules may look at, as of the moment of assessment: the client's history, blocks on
 * the parties, the submitter's latest security change and the most severe decision among their recent logins.
 */
public record PaymentContext(PaymentInstruction instruction, Instant at, PaymentHistory history, BlockLookup parties, List<Block> blocks,
        Optional<Instant> lastSensitiveChange, Optional<RiskDecision> riskiestLogin) {
    public PaymentContext {
        if (instruction == null || at == null || history == null || parties == null || blocks == null || lastSensitiveChange == null
                || riskiestLogin == null) {
            throw new InvalidValue("payment context");
        }
        blocks = List.copyOf(blocks);
    }
}
