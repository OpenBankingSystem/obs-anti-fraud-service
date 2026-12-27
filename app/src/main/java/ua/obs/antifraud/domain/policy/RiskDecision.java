package ua.obs.antifraud.domain.policy;

/** Ordered by severity. A decision can only be escalated, never relaxed. */
public enum RiskDecision {
    ALLOW, STEP_UP, DENY;

    public RiskDecision escalate(RiskDecision other) {
        return other.compareTo(this) > 0 ? other : this;
    }
}
