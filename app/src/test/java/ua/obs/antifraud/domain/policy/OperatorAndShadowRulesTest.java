package ua.obs.antifraud.domain.policy;

import static org.assertj.core.api.Assertions.*;
import static ua.obs.antifraud.domain.DomainFixtures.*;
import static ua.obs.antifraud.domain.policy.RiskDecision.*;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.block.Actor;
import ua.obs.antifraud.domain.block.Block;
import ua.obs.antifraud.domain.block.BlockEffect;
import ua.obs.antifraud.domain.block.BlockId;
import ua.obs.antifraud.domain.block.BlockPlacement;
import ua.obs.antifraud.domain.block.BlockSubject;
import ua.obs.antifraud.domain.block.CaseReference;
import ua.obs.antifraud.domain.block.EmployeeId;
import ua.obs.antifraud.domain.network.IpNetwork;

class OperatorAndShadowRulesTest {
    static final List<IpNetwork> CONFIGURED = List.of(IpNetwork.parse("203.0.113.0/24"));
    static final VelocitySnapshot QUIET = new VelocitySnapshot(1, 1, 1);
    final RiskPolicy policy = policy(CONFIGURED);

    @Test void operatorBlocksDecideWithTheStrictestEffectAndTheirOwnReason() {
        var customer = new UserId(uuid7());
        var attempt = attempt(customer, "198.51.100.7", NOW, "agent");
        var stepUp = block(new BlockSubject.Network(IpNetwork.parse("198.51.100.0/24")), BlockEffect.STEP_UP);
        var deny = block(new BlockSubject.User(customer), BlockEffect.DENY);

        var stepped = policy.evaluate(context(attempt, QUIET, List.of(stepUp)));
        assertThat(stepped.decision()).isEqualTo(STEP_UP);
        assertThat(stepped.assurance()).contains(AssurancePolicy.CUSTOMER_LOGIN_MFA_V1);
        assertThat(stepped.signals()).containsExactly(new RiskSignal(SignalCode.OPERATOR_BLOCK, STEP_UP));

        var denied = policy.evaluate(context(attempt, QUIET, List.of(stepUp, deny)));
        assertThat(denied.decision()).isEqualTo(DENY);
        assertThat(denied.reason()).isEqualTo(ReasonCode.RISK_CONTROL_DENIED);
        assertThat(denied.signals()).containsExactly(new RiskSignal(SignalCode.OPERATOR_BLOCK, DENY));
    }

    @Test void ignoresBlocksThatAreInactiveOrForAnotherSubject() {
        var attempt = attempt("198.51.100.7");
        var lifted = block(new BlockSubject.User(attempt.user()), BlockEffect.DENY).lift(
                new Actor(new WorkloadIdentity("spiffe://obs.test/operator"), EmployeeId.parse("7d4f3c52-8b2e-4e0a-9c6f-1a2b3c4d5e6f")),
                new CaseReference("closed"), NOW);
        var otherUser = block(new BlockSubject.User(new UserId(uuid7())), BlockEffect.DENY);
        var verdict = policy.evaluate(context(attempt, QUIET, List.of(lifted, otherUser)));
        assertThat(verdict.decision()).isEqualTo(ALLOW);
        assertThat(verdict.signals()).isEmpty();
    }

    @Test void configuredNetworkPolicyStillNamesADenialAlongsideAnOperatorBlock() {
        var attempt = attempt("203.0.113.9");
        var verdict = policy.evaluate(context(attempt, QUIET, List.of(block(new BlockSubject.User(attempt.user()), BlockEffect.DENY))));
        assertThat(verdict.reason()).isEqualTo(ReasonCode.NETWORK_POLICY_DENIED);
        assertThat(verdict.signals()).containsExactly(new RiskSignal(SignalCode.BLOCKED_NETWORK, DENY), new RiskSignal(SignalCode.OPERATOR_BLOCK, DENY));
    }

    @Test void policiesWithoutShadowRulesRecordNoShadowVerdict() {
        assertThat(policy.evaluate(context(attempt("198.51.100.1"), QUIET)).shadow()).isEmpty();
        assertThat(policy.rules()).allSatisfy(rule -> assertThat(rule.mode()).isEqualTo(RuleMode.ENFORCED));
    }

    @Test void demotedRulesOnlyRecordWhatTheyWouldHaveDemanded() {
        var shadowed = withShadow(new ShadowRules(Set.of(SignalCode.NETWORK_ACCOUNT_FAN_OUT), null, null, null, null));
        var verdict = shadowed.evaluate(context(attempt("198.51.100.1"), new VelocitySnapshot(1, 30, 30)));
        assertThat(verdict.decision()).isEqualTo(STEP_UP);
        assertThat(verdict.signals()).containsExactly(new RiskSignal(SignalCode.NETWORK_VELOCITY, STEP_UP));
        assertThat(verdict.shadow()).hasValueSatisfying(shadow -> {
            assertThat(shadow.signals()).containsExactly(new RiskSignal(SignalCode.NETWORK_ACCOUNT_FAN_OUT, DENY));
            assertThat(shadow.decision()).isEqualTo(DENY);
        });
    }

    @Test void candidateThresholdsReplaceTheEnforcedRuleInTheWouldBeDecision() {
        var stricter = withShadow(new ShadowRules(Set.of(), null, new Threshold(2, 5), null, null));
        var verdict = stricter.evaluate(context(attempt("198.51.100.1"), new VelocitySnapshot(2, 2, 1)));
        assertThat(verdict.decision()).isEqualTo(ALLOW);
        assertThat(verdict.shadow()).hasValueSatisfying(shadow -> {
            assertThat(shadow.signals()).containsExactly(new RiskSignal(SignalCode.USER_VELOCITY, STEP_UP));
            assertThat(shadow.decision()).isEqualTo(STEP_UP);
        });

        var looser = withShadow(new ShadowRules(Set.of(), null, new Threshold(5, 20), null, null));
        var relaxed = looser.evaluate(context(attempt("198.51.100.1"), new VelocitySnapshot(4, 4, 1)));
        assertThat(relaxed.decision()).isEqualTo(STEP_UP);
        assertThat(relaxed.shadow()).hasValueSatisfying(shadow -> {
            assertThat(shadow.signals()).isEmpty();
            assertThat(shadow.decision()).isEqualTo(ALLOW);
        });
        assertThat(looser.velocityQuery(attempt("198.51.100.1"), NOW).userCeiling()).isEqualTo(20);
    }

    @Test void aCandidateBlocklistIsTheCompleteProposedList() {
        var candidate = withShadow(new ShadowRules(Set.of(), List.of(IpNetwork.parse("192.0.2.0/24")), null, null, null));
        var stillConfigured = candidate.evaluate(context(attempt("203.0.113.5"), QUIET));
        assertThat(stillConfigured.decision()).isEqualTo(DENY);
        assertThat(stillConfigured.shadow()).hasValueSatisfying(shadow -> assertThat(shadow.decision()).isEqualTo(ALLOW));
        var proposed = candidate.evaluate(context(attempt("192.0.2.5"), QUIET));
        assertThat(proposed.decision()).isEqualTo(ALLOW);
        assertThat(proposed.shadow()).hasValueSatisfying(shadow -> {
            assertThat(shadow.signals()).containsExactly(new RiskSignal(SignalCode.BLOCKED_NETWORK, DENY));
            assertThat(shadow.decision()).isEqualTo(DENY);
        });
    }

    @Test void operatorBlocksStayEnforcedInTheWouldBeDecision() {
        var shadowed = withShadow(new ShadowRules(Set.of(SignalCode.USER_VELOCITY), null, null, null, null));
        var attempt = attempt("198.51.100.1");
        var verdict = shadowed.evaluate(context(attempt, QUIET, List.of(block(new BlockSubject.User(attempt.user()), BlockEffect.DENY))));
        assertThat(verdict.decision()).isEqualTo(DENY);
        assertThat(verdict.shadow()).hasValueSatisfying(shadow -> assertThat(shadow.decision()).isEqualTo(DENY));
    }

    @Test void rejectsShadowConfigurationThatIsAmbiguousOrDisarmsOperators() {
        assertThatThrownBy(() -> new ShadowRules(Set.of(SignalCode.OPERATOR_BLOCK), null, null, null, null)).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new ShadowRules(Set.of(SignalCode.USER_VELOCITY), null, new Threshold(2, 5), null, null))
                .isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new ShadowRules(Set.of(SignalCode.BLOCKED_NETWORK), CONFIGURED, null, null, null))
                .isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> withShadow(new ShadowRules(Set.of(), null, null, null, new Threshold(5, 51)))).isInstanceOf(InvalidValue.class);
        // A wider candidate network ceiling makes room for a wider candidate fan-out.
        assertThat(withShadow(new ShadowRules(Set.of(), null, null, new Threshold(10, 80), new Threshold(5, 70)))
                .velocityQuery(attempt("198.51.100.1"), NOW).networkCeiling()).isEqualTo(80);
    }

    @Test void shadowConfigurationIsPartOfThePolicyRevision() {
        var shadowed = withShadow(new ShadowRules(Set.of(SignalCode.NETWORK_ACCOUNT_FAN_OUT), null, null, null, null));
        assertThat(shadowed.revision()).isNotEqualTo(policy.revision());
        assertThat(withShadow(new ShadowRules(Set.of(), List.of(IpNetwork.parse("192.0.2.0/24")), null, null, null)).revision())
                .isNotEqualTo(withShadow(new ShadowRules(Set.of(), List.of(IpNetwork.parse("192.0.3.0/24")), null, null, null)).revision());
        assertThat(shadowed.summary()).contains("shadow=[demoted=[NETWORK_ACCOUNT_FAN_OUT]]");
        assertThat(shadowed.rules()).filteredOn(rule -> rule.mode() == RuleMode.SHADOW)
                .extracting(rule -> rule.rule().code()).containsExactly(SignalCode.NETWORK_ACCOUNT_FAN_OUT);
    }

    private static RiskPolicy withShadow(ShadowRules shadow) {
        return new RiskPolicy(Duration.ofMinutes(10), Duration.ofMinutes(5), AssurancePolicy.CUSTOMER_LOGIN_MFA_V1, CONFIGURED,
                new Threshold(3, 10), new Threshold(10, 50), new Threshold(5, 30), shadow);
    }

    private static Block block(BlockSubject subject, BlockEffect effect) {
        var operator = new Actor(new WorkloadIdentity("spiffe://obs.test/operator"), EmployeeId.parse("7d4f3c52-8b2e-4e0a-9c6f-1a2b3c4d5e6f"));
        return Block.place(new BlockId(uuid7()), new BlockPlacement(operator, new IdempotencyKey(uuid7().toString()), subject, effect,
                NOW.plus(Duration.ofHours(1)), new CaseReference("FRAUD-1")), NOW.minusSeconds(1));
    }
}
