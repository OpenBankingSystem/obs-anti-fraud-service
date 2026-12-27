package ua.obs.antifraud.domain.policy;

import java.util.Optional;
import ua.obs.antifraud.domain.block.BlockEffect;

/** Enforces active operator blocks on the customer or the client network; the strictest block wins. */
public record OperatorBlockRule() implements RiskRule {
    @Override public SignalCode code() {
        return SignalCode.OPERATOR_BLOCK;
    }

    @Override public Optional<RiskSignal> evaluate(RiskContext context) {
        return context.blocks().stream().filter(block -> block.appliesTo(context.attempt(), context.at()))
                .map(block -> block.effect() == BlockEffect.DENY ? RiskDecision.DENY : RiskDecision.STEP_UP)
                .reduce(RiskDecision::escalate).map(outcome -> new RiskSignal(code(), outcome));
    }
}
