package ua.obs.antifraud.infrastructure.config;

import java.time.Duration;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import org.springframework.boot.context.properties.ConfigurationProperties;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.network.IpNetwork;
import ua.obs.antifraud.domain.policy.AssurancePolicy;
import ua.obs.antifraud.domain.policy.RiskPolicy;
import ua.obs.antifraud.domain.policy.ShadowRules;
import ua.obs.antifraud.domain.policy.SignalCode;
import ua.obs.antifraud.domain.policy.Threshold;

/**
 * Policy configuration. {@code shadow-rules} names configured rules to run without enforcement; each
 * {@code shadow-*} value proposes a candidate that runs in shadow next to the enforced rule.
 */
@ConfigurationProperties("fraud.policy")
public record RiskPolicyProperties(Duration window, Duration decisionLifetime, String stepUpAssurancePolicy,
        List<String> blockedNetworks, List<String> shadowBlockedNetworks, Set<String> shadowRules,
        Limits userAttempts, Limits networkAttempts, Limits networkAccounts) {
    /** Enforced limits, plus an optional shadow candidate: both of its values or neither. */
    public record Limits(int stepUp, int deny, Integer shadowStepUp, Integer shadowDeny) {
        Threshold threshold() {
            return new Threshold(stepUp, deny);
        }

        Threshold candidate() {
            if (shadowStepUp == null && shadowDeny == null) return null;
            if (shadowStepUp == null || shadowDeny == null) throw new InvalidValue("shadow threshold");
            return new Threshold(shadowStepUp, shadowDeny);
        }
    }

    RiskPolicy toPolicy() {
        if (userAttempts == null || networkAttempts == null || networkAccounts == null) {
            throw new IllegalStateException("Velocity thresholds are required");
        }
        var demoted = EnumSet.noneOf(SignalCode.class);
        if (shadowRules != null) {
            for (String rule : shadowRules) {
                try {
                    demoted.add(SignalCode.valueOf(rule.strip()));
                } catch (IllegalArgumentException ex) {
                    throw new InvalidValue("shadow rule");
                }
            }
        }
        var shadow = new ShadowRules(demoted, networks(shadowBlockedNetworks), userAttempts.candidate(),
                networkAttempts.candidate(), networkAccounts.candidate());
        var blocked = networks(blockedNetworks);
        return new RiskPolicy(window, decisionLifetime, new AssurancePolicy(stepUpAssurancePolicy), blocked == null ? List.of() : blocked,
                userAttempts.threshold(), networkAttempts.threshold(), networkAccounts.threshold(), shadow);
    }

    /** {@code null} for an empty setting: no candidate blocklist rather than an empty one. */
    private static List<IpNetwork> networks(List<String> values) {
        return values == null || values.isEmpty() ? null : values.stream().map(IpNetwork::parse).toList();
    }
}
