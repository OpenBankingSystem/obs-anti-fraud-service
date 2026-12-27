package ua.obs.antifraud.domain.policy;

import java.util.Optional;
import java.util.function.ToIntFunction;

/** Applies a threshold to one measure of recent activity. */
public record VelocityRule(SignalCode code, Threshold threshold, ToIntFunction<VelocitySnapshot> measure) implements RiskRule {
    @Override public Optional<RiskSignal> evaluate(RiskContext context) {
        var outcome = threshold.classify(measure.applyAsInt(context.velocity()));
        return outcome == RiskDecision.ALLOW ? Optional.empty() : Optional.of(new RiskSignal(code, outcome));
    }
}
