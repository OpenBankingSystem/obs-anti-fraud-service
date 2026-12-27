package ua.obs.antifraud.infrastructure.config;

import static org.assertj.core.api.Assertions.*;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.policy.RuleMode;
import ua.obs.antifraud.domain.policy.SignalCode;

class RiskPolicyPropertiesTest {
    @Test void bindsShadowRulesAndCandidates() {
        var policy = properties(List.of(), Set.of(" NETWORK_ACCOUNT_FAN_OUT"), new RiskPolicyProperties.Limits(3, 10, 2, 6)).toPolicy();
        assertThat(policy.rules()).filteredOn(rule -> rule.mode() == RuleMode.SHADOW).extracting(rule -> rule.rule().code())
                .containsExactly(SignalCode.USER_VELOCITY, SignalCode.NETWORK_ACCOUNT_FAN_OUT);
        // An empty candidate blocklist means "no candidate", not "propose removing every blocked network".
        assertThat(properties(List.of(), Set.of(), new RiskPolicyProperties.Limits(3, 10, null, null)).toPolicy().rules())
                .allSatisfy(rule -> assertThat(rule.mode()).isEqualTo(RuleMode.ENFORCED));
    }

    @Test void rejectsUnknownRulesAndHalfConfiguredCandidates() {
        assertThatThrownBy(() -> properties(List.of(), Set.of("IMPOSSIBLE_TRAVEL"), new RiskPolicyProperties.Limits(3, 10, null, null)).toPolicy())
                .isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> properties(List.of(), Set.of("OPERATOR_BLOCK"), new RiskPolicyProperties.Limits(3, 10, null, null)).toPolicy())
                .isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> properties(List.of(), Set.of(), new RiskPolicyProperties.Limits(3, 10, 2, null)).toPolicy())
                .isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> properties(List.of("192.0.2.1/24"), Set.of(), new RiskPolicyProperties.Limits(3, 10, null, null)).toPolicy())
                .isInstanceOf(InvalidValue.class);
    }

    private static RiskPolicyProperties properties(List<String> shadowBlocked, Set<String> shadowRules, RiskPolicyProperties.Limits user) {
        return new RiskPolicyProperties(Duration.ofMinutes(10), Duration.ofMinutes(5), "customer-login-mfa-v1", List.of("203.0.113.0/24"),
                shadowBlocked, shadowRules, user, new RiskPolicyProperties.Limits(10, 50, null, null),
                new RiskPolicyProperties.Limits(5, 30, null, null));
    }
}
