package ua.obs.antifraud.domain.policy;

import ua.obs.antifraud.domain.InvalidValue;

/** Step-up and denial levels for one velocity measure. Observed counts include the current attempt. */
public record Threshold(int stepUpAt, int denyAt) {
    public static final int MAX = 10_000;

    public Threshold {
        if (stepUpAt < 2 || denyAt <= stepUpAt || denyAt > MAX) throw new InvalidValue("velocity threshold");
    }

    public RiskDecision classify(int observed) {
        if (observed >= denyAt) return RiskDecision.DENY;
        return observed >= stepUpAt ? RiskDecision.STEP_UP : RiskDecision.ALLOW;
    }
}
