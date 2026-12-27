package ua.obs.antifraud.domain.payment;

import static org.assertj.core.api.Assertions.*;
import static ua.obs.antifraud.domain.DomainFixtures.*;
import static ua.obs.antifraud.domain.PaymentFixtures.*;
import static ua.obs.antifraud.domain.payment.PaymentDecision.*;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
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
import ua.obs.antifraud.domain.counterparty.IdentifierKind;
import ua.obs.antifraud.domain.policy.RiskDecision;

class PaymentRiskPolicyTest {
    static final PaymentHistory KNOWN = new PaymentHistory(true, 10, 1_000_000, 0);
    static final PaymentHistory NEW = new PaymentHistory(false, 10, 1_000_000, 1);
    final PaymentRiskPolicy policy = policy(Set.of());
    final UserId submitter = new UserId(uuid7());

    @Test void aNewBeneficiaryAloneIsNoReasonToStopAPayment() {
        var verdict = evaluate(1_000, NEW, List.of(), Optional.empty(), Optional.of(RiskDecision.ALLOW));
        assertThat(verdict.decision()).isEqualTo(ALLOW);
        assertThat(verdict.reason()).isEqualTo(PaymentReason.BASELINE_RISK_ACCEPTED);
        assertThat(verdict.signals()).isEmpty();
        assertThat(verdict.shadow()).isEmpty();
    }

    @Test void holdsFirstPaymentsToNewBeneficiariesAfterASecurityChangeOrARiskyLogin() {
        var afterChange = evaluate(1_000, NEW, List.of(), Optional.of(NOW.minus(Duration.ofHours(71))), Optional.empty());
        assertThat(afterChange.decision()).isEqualTo(HOLD);
        assertThat(afterChange.reason()).isEqualTo(PaymentReason.PAYMENT_REVIEW_REQUIRED);
        assertThat(afterChange.signals()).containsExactly(new PaymentSignal(PaymentSignalCode.NEW_BENEFICIARY_AFTER_SECURITY_CHANGE, HOLD));
        assertThat(evaluate(1_000, NEW, List.of(), Optional.of(NOW.minus(Duration.ofHours(73))), Optional.empty()).decision()).isEqualTo(ALLOW);
        assertThat(evaluate(1_000, KNOWN, List.of(), Optional.of(NOW), Optional.empty()).decision()).isEqualTo(ALLOW);
        var afterRiskyLogin = evaluate(1_000, NEW, List.of(), Optional.empty(), Optional.of(RiskDecision.STEP_UP));
        assertThat(afterRiskyLogin.signals()).containsExactly(new PaymentSignal(PaymentSignalCode.NEW_BENEFICIARY_AFTER_RISKY_LOGIN, HOLD));
        assertThat(evaluate(1_000, KNOWN, List.of(), Optional.empty(), Optional.of(RiskDecision.STEP_UP)).decision()).isEqualTo(ALLOW);
    }

    @Test void holdsAmountsFarAboveAnythingTheClientPaidOnceThereIsEnoughHistory() {
        assertThat(evaluate(5_000_000, KNOWN, List.of(), Optional.empty(), Optional.empty()).decision()).isEqualTo(ALLOW);
        assertThat(evaluate(5_000_001, KNOWN, List.of(), Optional.empty(), Optional.empty()).signals())
                .containsExactly(new PaymentSignal(PaymentSignalCode.AMOUNT_ANOMALY, HOLD));
        assertThat(evaluate(100_000_000, new PaymentHistory(true, 4, 1_000, 0), List.of(), Optional.empty(), Optional.empty()).decision())
                .isEqualTo(ALLOW);
        assertThat(evaluate(Long.MAX_VALUE, new PaymentHistory(true, 9, Long.MAX_VALUE / 2, 0), List.of(), Optional.empty(), Optional.empty())
                .decision()).isEqualTo(ALLOW);
    }

    @Test void holdsThenDeniesFanOutToManyNewBeneficiaries() {
        assertThat(evaluate(1_000, new PaymentHistory(false, 0, 0, 4), List.of(), Optional.empty(), Optional.empty()).decision()).isEqualTo(ALLOW);
        assertThat(evaluate(1_000, new PaymentHistory(false, 0, 0, 5), List.of(), Optional.empty(), Optional.empty()).signals())
                .containsExactly(new PaymentSignal(PaymentSignalCode.BENEFICIARY_FAN_OUT, HOLD));
        var denied = evaluate(1_000, new PaymentHistory(false, 0, 0, 20), List.of(), Optional.empty(), Optional.empty());
        assertThat(denied.decision()).isEqualTo(DENY);
        assertThat(denied.reason()).isEqualTo(PaymentReason.PAYMENT_RISK_DENIED);
    }

    @Test void blocksOnTheSubmitterOrBeneficiaryHoldOrDenyWithTheirOwnReason() {
        var onBeneficiary = block(new BlockSubject.Counterparty(fingerprint(IdentifierKind.ACCOUNT, IBAN)), BlockEffect.STEP_UP);
        var held = evaluate(1_000, KNOWN, List.of(onBeneficiary), Optional.empty(), Optional.empty());
        assertThat(held.decision()).isEqualTo(HOLD);
        assertThat(held.signals()).containsExactly(new PaymentSignal(PaymentSignalCode.ACTIVE_BLOCK, HOLD));
        var onSubmitter = block(new BlockSubject.User(submitter), BlockEffect.DENY);
        var denied = evaluate(1_000, new PaymentHistory(false, 0, 0, 20), List.of(onBeneficiary, onSubmitter), Optional.empty(), Optional.empty());
        assertThat(denied.decision()).isEqualTo(DENY);
        assertThat(denied.reason()).isEqualTo(PaymentReason.RISK_CONTROL_DENIED);
        var elsewhere = block(new BlockSubject.User(new UserId(uuid7())), BlockEffect.DENY);
        assertThat(evaluate(1_000, KNOWN, List.of(elsewhere), Optional.empty(), Optional.empty()).decision()).isEqualTo(ALLOW);
    }

    @Test void shadowRulesRecordWithoutDecidingAndBlocksCannotBeShadowed() {
        var shadowed = policy(Set.of(PaymentSignalCode.BENEFICIARY_FAN_OUT));
        var verdict = shadowed.evaluate(context(instruction(submitter, 1_000), new PaymentHistory(false, 0, 0, 20), List.of(), Optional.empty(),
                Optional.empty()));
        assertThat(verdict.decision()).isEqualTo(ALLOW);
        assertThat(verdict.shadowSignals()).containsExactly(new PaymentSignal(PaymentSignalCode.BENEFICIARY_FAN_OUT, DENY));
        assertThat(verdict.shadow()).contains(DENY);
        assertThat(shadowed.revision()).isNotEqualTo(policy.revision());
        assertThatThrownBy(() -> policy(Set.of(PaymentSignalCode.ACTIVE_BLOCK))).isInstanceOf(InvalidValue.class);
    }

    @Test void rejectsUnsafeConfiguration() {
        assertThatThrownBy(() -> new PaymentRiskPolicy(Duration.ofDays(1), Duration.ofHours(72), Duration.ofHours(12), 5, 5, Duration.ofHours(24),
                5, 20, Duration.ofHours(24), Set.of())).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new PaymentRiskPolicy(Duration.ofDays(180), Duration.ofHours(72), Duration.ofHours(12), 1, 5,
                Duration.ofHours(24), 5, 20, Duration.ofHours(24), Set.of())).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new PaymentRiskPolicy(Duration.ofDays(180), Duration.ofHours(72), Duration.ofHours(12), 5, 5,
                Duration.ofHours(24), 5, 5, Duration.ofHours(24), Set.of())).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new PaymentRiskPolicy(Duration.ofDays(180), Duration.ofHours(72), Duration.ofHours(12), 5, 5,
                Duration.ofHours(24), 5, 20, Duration.ofDays(8), Set.of())).isInstanceOf(InvalidValue.class);
    }

    private PaymentVerdict evaluate(long amount, PaymentHistory history, List<Block> blocks, Optional<Instant> change,
            Optional<RiskDecision> login) {
        return policy.evaluate(context(instruction(submitter, amount), history, blocks, change, login));
    }

    private static Block block(BlockSubject subject, BlockEffect effect) {
        var operator = new Actor(new WorkloadIdentity("spiffe://obs.test/operator"), EmployeeId.parse("7d4f3c52-8b2e-4e0a-9c6f-1a2b3c4d5e6f"));
        return Block.place(new BlockId(uuid7()), new BlockPlacement(operator, new IdempotencyKey(uuid7().toString()), subject, effect,
                NOW.plus(Duration.ofHours(1)), new CaseReference("FRAUD-1")), NOW.minusSeconds(1));
    }
}
