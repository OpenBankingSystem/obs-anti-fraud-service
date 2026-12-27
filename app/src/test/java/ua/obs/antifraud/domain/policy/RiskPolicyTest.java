package ua.obs.antifraud.domain.policy;

import static org.assertj.core.api.Assertions.*;
import static ua.obs.antifraud.domain.DomainFixtures.*;
import static ua.obs.antifraud.domain.policy.RiskDecision.*;

import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.network.IpNetwork;

class RiskPolicyTest {
    final RiskPolicy policy = policy(List.of(IpNetwork.parse("203.0.113.0/24")));

    @Test void acceptsBaselineRiskWithoutSignalsOrAssurance() {
        var verdict = policy.evaluate(context(attempt("198.51.100.1"), new VelocitySnapshot(2, 9, 4)));
        assertThat(verdict.decision()).isEqualTo(ALLOW);
        assertThat(verdict.reason()).isEqualTo(ReasonCode.BASELINE_RISK_ACCEPTED);
        assertThat(verdict.assurance()).isEmpty();
        assertThat(verdict.signals()).isEmpty();
    }

    @Test void stepUpCarriesTheRecognizedAssurancePolicy() {
        var verdict = policy.evaluate(context(attempt("198.51.100.1"), new VelocitySnapshot(3, 1, 1)));
        assertThat(verdict.decision()).isEqualTo(STEP_UP);
        assertThat(verdict.reason()).isEqualTo(ReasonCode.AUTHENTICATION_ASSURANCE_REQUIRED);
        assertThat(verdict.assurance()).contains(AssurancePolicy.CUSTOMER_LOGIN_MFA_V1);
        assertThat(verdict.signals()).containsExactly(new RiskSignal(SignalCode.USER_VELOCITY, STEP_UP));
    }

    @Test void mostSevereSignalDecidesAndEveryFindingIsKeptForAudit() {
        var verdict = policy.evaluate(context(attempt("198.51.100.1"), new VelocitySnapshot(3, 50, 30)));
        assertThat(verdict.decision()).isEqualTo(DENY);
        assertThat(verdict.reason()).isEqualTo(ReasonCode.AUTHENTICATION_VELOCITY_DENIED);
        assertThat(verdict.assurance()).isEmpty();
        assertThat(verdict.signals()).containsExactly(new RiskSignal(SignalCode.USER_VELOCITY, STEP_UP),
                new RiskSignal(SignalCode.NETWORK_VELOCITY, DENY), new RiskSignal(SignalCode.NETWORK_ACCOUNT_FAN_OUT, DENY));
    }

    @Test void blockedNetworkNamesTheDenialEvenWhenVelocityAlsoDenies() {
        var verdict = policy.evaluate(context(attempt("203.0.113.200"), new VelocitySnapshot(10, 1, 1)));
        assertThat(verdict.decision()).isEqualTo(DENY);
        assertThat(verdict.reason()).isEqualTo(ReasonCode.NETWORK_POLICY_DENIED);
        assertThat(verdict.signals()).containsExactly(new RiskSignal(SignalCode.BLOCKED_NETWORK, DENY),
                new RiskSignal(SignalCode.USER_VELOCITY, DENY));
    }

    @Test void deniesCredentialStuffingLongBeforeRawNetworkVolume() {
        // 30 different customers passed the password check from one address: far below the 50-attempt NAT limit.
        var verdict = policy.evaluate(context(attempt("198.51.100.1"), new VelocitySnapshot(1, 30, 30)));
        assertThat(verdict.decision()).isEqualTo(DENY);
        assertThat(verdict.reason()).isEqualTo(ReasonCode.AUTHENTICATION_VELOCITY_DENIED);
        assertThat(verdict.signals()).containsExactly(new RiskSignal(SignalCode.NETWORK_VELOCITY, STEP_UP),
                new RiskSignal(SignalCode.NETWORK_ACCOUNT_FAN_OUT, DENY));
        // One busy customer behind the same NAT is not fan-out.
        assertThat(policy.evaluate(context(attempt("198.51.100.1"), new VelocitySnapshot(2, 30, 4))).signals())
                .containsExactly(new RiskSignal(SignalCode.NETWORK_VELOCITY, STEP_UP));
    }

    @Test void queriesTheWindowWithDenialCeilingsForTheAttemptsVelocityNetwork() {
        var attempt = attempt("2001:db8:1:2:3:4:5:6");
        var query = policy.velocityQuery(attempt, NOW);
        assertThat(query.user()).isEqualTo(attempt.user());
        assertThat(query.network()).hasToString("2001:db8:1:2::/64");
        assertThat(query.since()).isEqualTo(NOW.minus(Duration.ofMinutes(10)));
        assertThat(query.userCeiling()).isEqualTo(10);
        assertThat(query.networkCeiling()).isEqualTo(50);
        assertThat(policy.validUntil(NOW)).isEqualTo(NOW.plus(Duration.ofMinutes(5)));
    }

    @Test void revisionIdentifiesTheEffectiveConfiguration() {
        var reordered = policy(List.of(IpNetwork.parse("2001:db8::/32"), IpNetwork.parse("203.0.113.0/24")));
        assertThat(reordered.revision()).isEqualTo(policy(List.of(IpNetwork.parse("203.0.113.0/24"), IpNetwork.parse("2001:db8::/32"))).revision());
        assertThat(reordered.revision()).isNotEqualTo(policy.revision());
        assertThat(policy.revision()).isNotEqualTo(new RiskPolicy(Duration.ofMinutes(10), Duration.ofMinutes(5),
                AssurancePolicy.CUSTOMER_LOGIN_MFA_V1, List.of(IpNetwork.parse("203.0.113.0/24")),
                new Threshold(3, 10), new Threshold(10, 50), new Threshold(5, 29)).revision());
        assertThat(policy.summary()).doesNotContain("203.0.113");
    }

    @Test void rejectsUnsafeConfiguration() {
        var mfa = AssurancePolicy.CUSTOMER_LOGIN_MFA_V1;
        var user = new Threshold(3, 10);
        var network = new Threshold(10, 50);
        var accounts = new Threshold(5, 30);
        assertThatThrownBy(() -> new RiskPolicy(Duration.ofSeconds(29), Duration.ofMinutes(5), mfa, List.of(), user, network, accounts)).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new RiskPolicy(Duration.ofHours(25), Duration.ofMinutes(5), mfa, List.of(), user, network, accounts)).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new RiskPolicy(Duration.ofMinutes(10), Duration.ofSeconds(29), mfa, List.of(), user, network, accounts)).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new RiskPolicy(Duration.ofMinutes(10), Duration.ofMinutes(6), mfa, List.of(), user, network, accounts)).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new RiskPolicy(Duration.ofMinutes(10), Duration.ofMinutes(5), mfa, List.of(), user, network, new Threshold(5, 51)))
                .isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new Threshold(1, 5)).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new Threshold(5, 5)).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new Threshold(2, Threshold.MAX + 1)).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new AssurancePolicy("customer-login-password-only")).isInstanceOf(InvalidValue.class);
    }

    @Test void verdictsCannotBeAssembledInconsistently() {
        var deny = List.of(new RiskSignal(SignalCode.USER_VELOCITY, DENY));
        assertThatThrownBy(() -> new Verdict(ALLOW, ReasonCode.AUTHENTICATION_VELOCITY_DENIED, null, List.of(), null)).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new Verdict(STEP_UP, ReasonCode.AUTHENTICATION_ASSURANCE_REQUIRED, null, List.of(), null)).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new Verdict(ALLOW, ReasonCode.BASELINE_RISK_ACCEPTED, AssurancePolicy.CUSTOMER_LOGIN_MFA_V1, List.of(), null))
                .isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new Verdict(ALLOW, ReasonCode.BASELINE_RISK_ACCEPTED, null, deny, null)).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new RiskSignal(SignalCode.USER_VELOCITY, ALLOW)).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new VelocitySnapshot(1, 2, 3)).isInstanceOf(InvalidValue.class);
    }
}
