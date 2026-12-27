package ua.obs.antifraud.domain.policy;

import java.util.Optional;

/** A deterministic check that may demand step-up or denial. Rules never lower another rule's outcome. */
public sealed interface RiskRule permits BlockedNetworkRule, OperatorBlockRule, VelocityRule {
    /** The only code this rule emits; it also names the rule in shadow configuration. */
    SignalCode code();

    Optional<RiskSignal> evaluate(RiskContext context);
}
