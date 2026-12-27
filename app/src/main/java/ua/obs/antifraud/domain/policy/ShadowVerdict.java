package ua.obs.antifraud.domain.policy;

import java.util.List;
import ua.obs.antifraud.domain.InvalidValue;

/**
 * What shadow rules found, and the decision the policy would have made had every shadow rule been enforced
 * (each candidate replacing the rule it challenges). Recorded for audit and tuning; never returned to callers.
 */
public record ShadowVerdict(RiskDecision decision, List<RiskSignal> signals) {
    public ShadowVerdict {
        if (decision == null || signals == null) throw new InvalidValue("shadow verdict");
        signals = List.copyOf(signals);
    }
}
