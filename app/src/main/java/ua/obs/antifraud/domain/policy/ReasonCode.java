package ua.obs.antifraud.domain.policy;

/**
 * The reason a caller sees. It is deliberately coarse so callers learn nothing about rule internals or
 * thresholds; the precise {@link RiskSignal}s stay in the audit trail.
 */
public enum ReasonCode {
    BASELINE_RISK_ACCEPTED(RiskDecision.ALLOW),
    AUTHENTICATION_ASSURANCE_REQUIRED(RiskDecision.STEP_UP),
    AUTHENTICATION_VELOCITY_DENIED(RiskDecision.DENY),
    NETWORK_POLICY_DENIED(RiskDecision.DENY),
    RISK_CONTROL_DENIED(RiskDecision.DENY);

    private final RiskDecision decision;

    ReasonCode(RiskDecision decision) {
        this.decision = decision;
    }

    public RiskDecision decision() {
        return decision;
    }
}
