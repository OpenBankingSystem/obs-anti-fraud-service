package ua.obs.antifraud.domain.policy;

import ua.obs.antifraud.domain.InvalidValue;

/** One rule's finding and the decision it demands. Signals are audit evidence, never returned to callers. */
public record RiskSignal(SignalCode code, RiskDecision outcome) {
    public RiskSignal {
        if (code == null || outcome == null || outcome == RiskDecision.ALLOW) throw new InvalidValue("risk signal");
    }
}
