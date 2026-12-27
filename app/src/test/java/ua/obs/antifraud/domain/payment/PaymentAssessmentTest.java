package ua.obs.antifraud.domain.payment;

import static org.assertj.core.api.Assertions.*;
import static ua.obs.antifraud.domain.DomainFixtures.*;
import static ua.obs.antifraud.domain.PaymentFixtures.*;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.block.Actor;
import ua.obs.antifraud.domain.block.CaseReference;
import ua.obs.antifraud.domain.block.EmployeeId;
import ua.obs.antifraud.domain.counterparty.IdentifierKind;
import ua.obs.antifraud.domain.review.AssessmentLabel;
import ua.obs.antifraud.domain.review.ReviewOutcome;
import ua.obs.antifraud.domain.review.ReviewRejected;
import ua.obs.antifraud.domain.review.ReviewResolution;

class PaymentAssessmentTest {
    static final Actor ANALYST = new Actor(new WorkloadIdentity("spiffe://obs.test/operator"), EmployeeId.parse("7d4f3c52-8b2e-4e0a-9c6f-1a2b3c4d5e6f"));
    final PaymentRiskPolicy policy = policy(Set.of());

    @Test void allowedAndDeniedPaymentsAreFinalImmediately() {
        assertThat(assess(new PaymentHistory(true, 0, 0, 0)).statusAt(NOW)).isEqualTo(PaymentRiskStatus.CLEARED);
        var denied = assess(new PaymentHistory(false, 0, 0, 20));
        assertThat(denied.statusAt(NOW)).isEqualTo(PaymentRiskStatus.REJECTED);
        assertThat(denied.reviewDeadline()).isEmpty();
        assertThatThrownBy(() -> denied.resolve(resolution(ReviewOutcome.RELEASE, AssessmentLabel.LEGITIMATE, NOW)))
                .isInstanceOf(ReviewRejected.NotPending.class);
    }

    @Test void aHoldWaitsForAnAnalystAndOnlyAReleaseLetsThePaymentGo() {
        var held = assess(new PaymentHistory(false, 0, 0, 5));
        assertThat(held.statusAt(NOW)).isEqualTo(PaymentRiskStatus.PENDING_REVIEW);
        assertThat(held.reviewDeadline()).contains(NOW.plus(Duration.ofHours(24)));
        assertThat(held.beneficiaryNew()).isTrue();
        var released = held.resolve(resolution(ReviewOutcome.RELEASE, AssessmentLabel.LEGITIMATE, NOW.plusSeconds(60)));
        assertThat(released.statusAt(NOW.plusSeconds(61))).isEqualTo(PaymentRiskStatus.RELEASED);
        assertThatThrownBy(() -> released.resolve(resolution(ReviewOutcome.REJECT, AssessmentLabel.CONFIRMED_FRAUD, NOW.plusSeconds(62))))
                .isInstanceOf(ReviewRejected.NotPending.class);
        var rejected = held.resolve(resolution(ReviewOutcome.REJECT, AssessmentLabel.CONFIRMED_FRAUD, NOW.plusSeconds(60)));
        assertThat(rejected.statusAt(NOW.plusSeconds(61))).isEqualTo(PaymentRiskStatus.REJECTED);
    }

    @Test void anUnresolvedHoldExpiresAsARejectionAndCannotBeResolvedLate() {
        var held = assess(new PaymentHistory(false, 0, 0, 5));
        var deadline = held.reviewDeadline().orElseThrow();
        assertThat(held.statusAt(deadline.minusNanos(1000))).isEqualTo(PaymentRiskStatus.PENDING_REVIEW);
        assertThat(held.statusAt(deadline)).isEqualTo(PaymentRiskStatus.EXPIRED);
        assertThatThrownBy(() -> held.resolve(resolution(ReviewOutcome.RELEASE, AssessmentLabel.LEGITIMATE, deadline)))
                .isInstanceOf(ReviewRejected.NotPending.class);
    }

    @Test void releasingAPaymentLabelledAsFraudIsContradictory() {
        assertThatThrownBy(() -> resolution(ReviewOutcome.RELEASE, AssessmentLabel.SUSPECTED_FRAUD, NOW)).isInstanceOf(InvalidValue.class);
        assertThat(resolution(ReviewOutcome.REJECT, AssessmentLabel.LEGITIMATE, NOW).outcome()).isEqualTo(ReviewOutcome.REJECT);
    }

    @Test void replaysOnlyTheIdenticalRequestAndRefusesStaleOnes() {
        var instruction = instruction(new UserId(uuid7()), 1_000);
        var request = request(instruction);
        var assessment = assess(request, new PaymentHistory(true, 0, 0, 0));
        assertThat(assessment.replay(request.fingerprint())).isSameAs(assessment);
        var altered = new PaymentAssessmentRequest(request.caller(), request.idempotencyKey(), new PaymentInstruction(instruction.client(),
                instruction.submitter(), instruction.payment(), 1, instruction.contentHash(), NOW, new Money(1_001, "UAH"), "DOMESTIC",
                instruction.beneficiaryAccount(), instruction.beneficiaryTaxId()));
        assertThatThrownBy(() -> assessment.replay(altered.fingerprint())).isInstanceOf(PaymentRiskRejected.IdempotencyConflict.class);
        var stale = new PaymentInstruction(instruction.client(), instruction.submitter(), instruction.payment(), 1, instruction.contentHash(),
                NOW.minusSeconds(61), instruction.amount(), "DOMESTIC", null, null);
        assertThatThrownBy(() -> assess(request(stale), new PaymentHistory(true, 0, 0, 0))).isInstanceOf(PaymentRiskRejected.StaleInstruction.class);
    }

    private PaymentAssessment assess(PaymentHistory history) {
        return assess(request(instruction(new UserId(uuid7()), 1_000)), history);
    }

    private PaymentAssessment assess(PaymentAssessmentRequest request, PaymentHistory history) {
        var context = context(request.instruction(), history, List.of(), Optional.empty(), Optional.empty());
        return PaymentAssessment.assess(new PaymentAssessmentId(uuid7()), request, policy, context, fingerprint(IdentifierKind.ACCOUNT, IBAN),
                null);
    }

    private static ReviewResolution resolution(ReviewOutcome outcome, AssessmentLabel label, Instant at) {
        return new ReviewResolution(ANALYST, outcome, label, new CaseReference("FRAUD-7"), at);
    }
}
