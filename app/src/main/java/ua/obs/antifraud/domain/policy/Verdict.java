package ua.obs.antifraud.domain.policy;

import java.util.List;
import java.util.Optional;
import ua.obs.antifraud.domain.InvalidValue;

/**
 * The combined outcome of the enforced rules. The most severe signal decides; among denials the earliest rule
 * in policy order names the reason. Step-up always carries the assurance policy the caller must satisfy.
 * {@code shadowVerdict} is present only when the policy runs shadow rules.
 */
public record Verdict(RiskDecision decision, ReasonCode reason, AssurancePolicy requiredAssurance, List<RiskSignal> signals,
        ShadowVerdict shadowVerdict) {
    public Verdict {
        signals = List.copyOf(signals);
        if (decision == null || reason == null || reason.decision() != decision
                || (decision == RiskDecision.STEP_UP) != (requiredAssurance != null)
                || signals.stream().anyMatch(signal -> signal.outcome().compareTo(decision) > 0)) {
            throw new InvalidValue("verdict");
        }
    }

    static Verdict of(List<RiskSignal> signals, AssurancePolicy stepUpAssurance, ShadowVerdict shadow) {
        var decision = signals.stream().map(RiskSignal::outcome).reduce(RiskDecision.ALLOW, RiskDecision::escalate);
        return switch (decision) {
            case ALLOW -> new Verdict(decision, ReasonCode.BASELINE_RISK_ACCEPTED, null, signals, shadow);
            case STEP_UP -> new Verdict(decision, ReasonCode.AUTHENTICATION_ASSURANCE_REQUIRED, stepUpAssurance, signals, shadow);
            case DENY -> new Verdict(decision, signals.stream().filter(signal -> signal.outcome() == RiskDecision.DENY)
                    .findFirst().orElseThrow().code().denial(), null, signals, shadow);
        };
    }

    public Optional<AssurancePolicy> assurance() {
        return Optional.ofNullable(requiredAssurance);
    }

    public Optional<ShadowVerdict> shadow() {
        return Optional.ofNullable(shadowVerdict);
    }
}
