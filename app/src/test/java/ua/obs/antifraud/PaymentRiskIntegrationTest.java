package ua.obs.antifraud;

import static org.assertj.core.api.Assertions.*;

import io.grpc.ManagedChannel;
import io.grpc.Status;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import ua.obs.antifraud.api.v1.AssessPaymentRiskRequest;
import ua.obs.antifraud.api.v1.AssessmentLabel;
import ua.obs.antifraud.api.v1.BlockEffect;
import ua.obs.antifraud.api.v1.CheckPaymentDispatchRequest;
import ua.obs.antifraud.api.v1.CounterpartyIdentifier;
import ua.obs.antifraud.api.v1.CounterpartyKind;
import ua.obs.antifraud.api.v1.GetPaymentRiskAssessmentRequest;
import ua.obs.antifraud.api.v1.LabelAuthenticationDecisionRequest;
import ua.obs.antifraud.api.v1.ListBlocksRequest;
import ua.obs.antifraud.api.v1.ListPaymentReviewsRequest;
import ua.obs.antifraud.api.v1.PaymentRiskAssessment;
import ua.obs.antifraud.api.v1.PaymentRiskDecision;
import ua.obs.antifraud.api.v1.PaymentRiskServiceGrpc;
import ua.obs.antifraud.api.v1.PaymentRiskStatus;
import ua.obs.antifraud.api.v1.PlaceBlockRequest;
import ua.obs.antifraud.api.v1.RecordSecurityEventRequest;
import ua.obs.antifraud.api.v1.ResolvePaymentReviewRequest;
import ua.obs.antifraud.api.v1.ReviewOutcome;
import ua.obs.antifraud.api.v1.ReviewStatus;
import ua.obs.antifraud.api.v1.SecurityEventServiceGrpc;
import ua.obs.antifraud.api.v1.SecurityEventType;
import ua.obs.antifraud.interfaces.grpc.ProtoTime;

/** Payment decisions, the analyst review queue and how both feed later decisions. */
class PaymentRiskIntegrationTest extends IntegrationTestSupport {
    static final String EMPLOYEE = "7d4f3c52-8b2e-4e0a-9c6f-1a2b3c4d5e6f";
    static final String[] IBANS = {"UA213223130000026007233566001", "UA713223130000026009876543210", "UA733223130000026001111111111",
            "UA263223130000026002222222222", "UA763223130000026003333333333", "UA293223130000026004444444444", "UA793223130000026005555555555",
            "UA323223130000026006666666666"};
    static final PaymentRiskDecision P_ALLOW = PaymentRiskDecision.PAYMENT_RISK_DECISION_ALLOW;
    static final PaymentRiskDecision P_HOLD = PaymentRiskDecision.PAYMENT_RISK_DECISION_HOLD;
    static final PaymentRiskDecision P_DENY = PaymentRiskDecision.PAYMENT_RISK_DECISION_DENY;

    @Test void aNewBeneficiaryClearsUnlessTheSubmitterJustChangedSecuritySettingsThenAnAnalystDecides() {
        String client = newUser();
        String user = newUser();
        var first = pay(payment(client, user, 100_000, IBANS[0]));
        assertThat(first.getDecision()).isEqualTo(P_ALLOW);
        assertThat(first.getStatus()).isEqualTo(PaymentRiskStatus.PAYMENT_RISK_STATUS_CLEARED);
        assertThat(first.getReasonCode()).isEqualTo("BASELINE_RISK_ACCEPTED");
        assertThat(first.hasReviewDeadline()).isFalse();

        securityChange(user, SecurityEventType.SECURITY_EVENT_TYPE_SECOND_FACTOR_ENROLLED);
        var held = pay(payment(client, user, 100_000, IBANS[1]));
        assertThat(held.getDecision()).isEqualTo(P_HOLD);
        assertThat(held.getStatus()).isEqualTo(PaymentRiskStatus.PAYMENT_RISK_STATUS_PENDING_REVIEW);
        assertThat(held.getReasonCode()).isEqualTo("PAYMENT_REVIEW_REQUIRED");
        assertThat(ProtoTime.instant(held.getReviewDeadline())).isEqualTo(now.get().plus(Duration.ofHours(24)));
        assertThat(pay(payment(client, user, 100_000, IBANS[0])).getDecision()).isEqualTo(P_ALLOW);

        var get = GetPaymentRiskAssessmentRequest.newBuilder().setAssessmentId(held.getAssessmentId()).build();
        assertThat(payments(paymentChannel).getPaymentRiskAssessment(get)).isEqualTo(held);
        failure(() -> payments(authChannel).getPaymentRiskAssessment(get), Status.Code.PERMISSION_DENIED, "WORKLOAD_ACCESS_DENIED");
        failure(() -> payments(paymentChannel).getPaymentRiskAssessment(get.toBuilder().setAssessmentId(newUser()).build()), Status.Code.NOT_FOUND,
                "ASSESSMENT_NOT_FOUND");

        var queue = control(operatorChannel).listPaymentReviews(ListPaymentReviewsRequest.newBuilder().setEmployeeId(EMPLOYEE).build());
        assertThat(queue.getReviewsList()).singleElement().satisfies(review -> {
            assertThat(review.getAssessmentId()).isEqualTo(held.getAssessmentId());
            assertThat(review.getSignalsList()).containsExactly("NEW_BENEFICIARY_AFTER_SECURITY_CHANGE:HOLD");
            assertThat(review.getBeneficiaryAccount().getHint()).isEqualTo("UA…3210");
            assertThat(review.getBeneficiaryTaxId().getHint()).isEqualTo("…570");
            assertThat(review.getNewBeneficiary()).isTrue();
            assertThat(review.getAmountMinor()).isEqualTo(100_000);
            assertThat(review.getStatus()).isEqualTo(ReviewStatus.REVIEW_STATUS_PENDING);
        });

        now.updateAndGet(t -> t.plusSeconds(30));
        var release = resolve(held, ReviewOutcome.REVIEW_OUTCOME_RELEASE, AssessmentLabel.ASSESSMENT_LABEL_LEGITIMATE);
        var released = control(operatorChannel).resolvePaymentReview(release);
        assertThat(released.getStatus()).isEqualTo(ReviewStatus.REVIEW_STATUS_RELEASED);
        assertThat(released.getResolvedByEmployeeId()).isEqualTo(EMPLOYEE);
        assertThat(control(operatorChannel).resolvePaymentReview(release)).isEqualTo(released);
        failure(() -> control(operatorChannel).resolvePaymentReview(release.toBuilder().setOutcome(ReviewOutcome.REVIEW_OUTCOME_REJECT).build()),
                Status.Code.FAILED_PRECONDITION, "REVIEW_NOT_PENDING");
        assertThat(payments(paymentChannel).getPaymentRiskAssessment(get).getStatus()).isEqualTo(PaymentRiskStatus.PAYMENT_RISK_STATUS_RELEASED);
        assertThat(jdbc.queryForObject("SELECT label FROM anti_fraud.assessment_labels WHERE assessment_id = ?::uuid", String.class,
                held.getAssessmentId())).isEqualTo("LEGITIMATE");

        // A released payment makes its beneficiary known: the next one is not held again.
        securityChange(user, SecurityEventType.SECURITY_EVENT_TYPE_CREDENTIAL_SET);
        assertThat(pay(payment(client, user, 100_000, IBANS[1])).getDecision()).isEqualTo(P_ALLOW);
    }

    @Test void confirmedFraudRejectsThePaymentAndWatchlistsTheBeneficiaryForEveryClient() {
        String user = newUser();
        securityChange(user, SecurityEventType.SECURITY_EVENT_TYPE_CREDENTIAL_SET);
        var held = pay(payment(newUser(), user, 2_500_000, IBANS[2]));
        failure(() -> control(operatorChannel).resolvePaymentReview(resolve(held, ReviewOutcome.REVIEW_OUTCOME_RELEASE,
                AssessmentLabel.ASSESSMENT_LABEL_CONFIRMED_FRAUD)), Status.Code.INVALID_ARGUMENT, "INVALID_REQUEST");
        var rejected = control(operatorChannel).resolvePaymentReview(resolve(held, ReviewOutcome.REVIEW_OUTCOME_REJECT,
                AssessmentLabel.ASSESSMENT_LABEL_CONFIRMED_FRAUD));
        assertThat(rejected.getStatus()).isEqualTo(ReviewStatus.REVIEW_STATUS_REJECTED);
        assertThat(payments(paymentChannel).getPaymentRiskAssessment(GetPaymentRiskAssessmentRequest.newBuilder()
                .setAssessmentId(held.getAssessmentId()).build()).getStatus()).isEqualTo(PaymentRiskStatus.PAYMENT_RISK_STATUS_REJECTED);

        var watchlisted = control(operatorChannel).listBlocks(ListBlocksRequest.newBuilder().setEmployeeId(EMPLOYEE)
                .setCounterparty(account(IBANS[2])).build());
        assertThat(watchlisted.getBlocksList()).singleElement().satisfies(block -> {
            assertThat(block.getPlacedByPolicy()).isEqualTo("CONFIRMED_FRAUD");
            assertThat(block.getEffect()).isEqualTo(BlockEffect.BLOCK_EFFECT_DENY);
            assertThat(block.getCounterparty().getHint()).isEqualTo("UA…1111");
        });
        var elsewhere = pay(payment(newUser(), newUser(), 1_000, IBANS[2]));
        assertThat(elsewhere.getDecision()).isEqualTo(P_DENY);
        assertThat(elsewhere.getReasonCode()).isEqualTo("RISK_CONTROL_DENIED");
        assertThat(elsewhere.getStatus()).isEqualTo(PaymentRiskStatus.PAYMENT_RISK_STATUS_REJECTED);
    }

    @Test void anUnresolvedHoldExpiresAsARejection() {
        String user = newUser();
        securityChange(user, SecurityEventType.SECURITY_EVENT_TYPE_CONTACT_CHANGED);
        var held = pay(payment(newUser(), user, 1_000, IBANS[3]));
        now.updateAndGet(t -> t.plus(Duration.ofHours(24)));
        assertThat(payments(paymentChannel).getPaymentRiskAssessment(GetPaymentRiskAssessmentRequest.newBuilder()
                .setAssessmentId(held.getAssessmentId()).build()).getStatus()).isEqualTo(PaymentRiskStatus.PAYMENT_RISK_STATUS_EXPIRED);
        assertThat(control(operatorChannel).listPaymentReviews(ListPaymentReviewsRequest.newBuilder().setEmployeeId(EMPLOYEE).build())
                .getReviewsList()).isEmpty();
        assertThat(control(operatorChannel).listPaymentReviews(ListPaymentReviewsRequest.newBuilder().setEmployeeId(EMPLOYEE)
                .setIncludeClosed(true).build()).getReviewsList()).extracting(review -> review.getStatus())
                .containsExactly(ReviewStatus.REVIEW_STATUS_EXPIRED);
        failure(() -> control(operatorChannel).resolvePaymentReview(resolve(held, ReviewOutcome.REVIEW_OUTCOME_RELEASE,
                AssessmentLabel.ASSESSMENT_LABEL_LEGITIMATE)), Status.Code.FAILED_PRECONDITION, "REVIEW_NOT_PENDING");
    }

    @Test void holdsAmountAnomaliesFanOutAndPaymentsAfterRiskyLogins() {
        String steady = newUser();
        String steadyUser = newUser();
        for (int i = 0; i < 5; i++) assertThat(pay(payment(steady, steadyUser, 100_000, IBANS[0])).getDecision()).isEqualTo(P_ALLOW);
        assertThat(pay(payment(steady, steadyUser, 500_000, IBANS[0])).getDecision()).isEqualTo(P_ALLOW);
        var anomaly = pay(payment(steady, steadyUser, 2_500_001, IBANS[0]));
        assertThat(anomaly.getDecision()).isEqualTo(P_HOLD);
        assertThat(signals(anomaly)).isEqualTo("AMOUNT_ANOMALY:HOLD");

        String spreading = newUser();
        String spreadingUser = newUser();
        for (int i = 1; i <= 4; i++) assertThat(pay(payment(spreading, spreadingUser, 1_000, IBANS[i])).getDecision()).isEqualTo(P_ALLOW);
        var fanOut = pay(payment(spreading, spreadingUser, 1_000, IBANS[5]));
        assertThat(fanOut.getDecision()).isEqualTo(P_HOLD);
        assertThat(signals(fanOut)).isEqualTo("BENEFICIARY_FAN_OUT:HOLD");

        String risky = newUser();
        for (int i = 1; i <= 3; i++) assess(request(risky, "198.51.100." + i));
        var afterRiskyLogin = pay(payment(newUser(), risky, 1_000, IBANS[6]));
        assertThat(afterRiskyLogin.getDecision()).isEqualTo(P_HOLD);
        assertThat(signals(afterRiskyLogin)).isEqualTo("NEW_BENEFICIARY_AFTER_RISKY_LOGIN:HOLD");
    }

    @Test void olderNumericCodesBelongToTheSameHistoryAndStayUsable() {
        String client = newUser();
        String user = newUser();
        AssessPaymentRiskRequest first = null;
        PaymentRiskAssessment recorded = null;
        for (int i = 0; i < 5; i++) {
            var request = payment(client, user, 100_000, IBANS[0]);
            recorded = pay(request);
            first = request;
        }
        // As the service stored them while it accepted numeric codes: the fingerprint covers the code it received.
        var old = first;
        jdbc.update("UPDATE anti_fraud.payment_assessments SET currency = '980' WHERE client_id = ?::uuid", client);
        jdbc.update("UPDATE anti_fraud.payment_assessments SET payload_hash = ? WHERE assessment_id = ?::uuid", numericFingerprint(old), recorded.getAssessmentId());

        assertThat(pay(old)).as("a retry that now sends UAH").isEqualTo(recorded);
        failure(() -> pay(old.toBuilder().setAmountMinor(100_001).build()), Status.Code.ALREADY_EXISTS, "IDEMPOTENCY_CONFLICT");
        failure(() -> pay(old.toBuilder().setCurrency("USD").build()), Status.Code.ALREADY_EXISTS, "IDEMPOTENCY_CONFLICT");
        assertThat(payments(paymentChannel).checkPaymentDispatch(ua.obs.antifraud.api.v1.CheckPaymentDispatchRequest.newBuilder().setAssessmentId(recorded.getAssessmentId())
                .setClientId(client).setPaymentId(old.getPaymentId()).setContentHash(old.getContentHash()).setBeneficiaryAccount(old.getBeneficiaryAccount())
                .setBeneficiaryTaxId(old.getBeneficiaryTaxId()).build()).getAllowed()).as("an approved payment can still be sent").isTrue();

        var anomaly = pay(payment(client, user, 500_001, IBANS[0]));
        assertThat(anomaly.getDecision()).isEqualTo(P_HOLD);
        assertThat(signals(anomaly)).isEqualTo("AMOUNT_ANOMALY:HOLD");
        assertThat(pay(payment(client, user, 500_001, IBANS[0]).toBuilder().setCurrency("USD").build()).getDecision()).as("another currency has its own history").isEqualTo(P_ALLOW);
    }

    private static byte[] numericFingerprint(AssessPaymentRiskRequest request) {
        var instruction = new ua.obs.antifraud.domain.payment.PaymentInstruction(ua.obs.antifraud.domain.payment.ClientId.parse(request.getClientId()),
                ua.obs.antifraud.domain.attempt.UserId.parse(request.getUserId()), ua.obs.antifraud.domain.payment.PaymentId.parse(request.getPaymentId()), request.getPaymentRevision(),
                request.getContentHash(), ProtoTime.instant(request.getRequestedAt()), new ua.obs.antifraud.domain.payment.Money(request.getAmountMinor(), "980"), request.getPaymentType(),
                ua.obs.antifraud.domain.counterparty.CounterpartyIdentifier.parse(ua.obs.antifraud.domain.counterparty.IdentifierKind.ACCOUNT, request.getBeneficiaryAccount(), false),
                ua.obs.antifraud.domain.counterparty.CounterpartyIdentifier.parse(ua.obs.antifraud.domain.counterparty.IdentifierKind.TAX_ID, request.getBeneficiaryTaxId(), false));
        return new ua.obs.antifraud.domain.payment.PaymentAssessmentRequest(new ua.obs.antifraud.domain.WorkloadIdentity(PAYMENT),
                new ua.obs.antifraud.domain.IdempotencyKey(request.getIdempotencyKey()), instruction).fingerprint().digest();
    }

    @Test void blocksOnTheSubmitterOrBeneficiaryApply() {
        String blocked = newUser();
        place(PlaceBlockRequest.newBuilder().setUserId(blocked), BlockEffect.BLOCK_EFFECT_DENY);
        var denied = pay(payment(newUser(), blocked, 1_000, IBANS[0]));
        assertThat(denied.getDecision()).isEqualTo(P_DENY);
        assertThat(denied.getReasonCode()).isEqualTo("RISK_CONTROL_DENIED");
        assertThat(jdbc.queryForObject("SELECT payload FROM anti_fraud.audit_outbox WHERE payload::jsonb->>'action'='PAYMENT_RISK_DENIED' AND payload::jsonb->'resource'->>'id'=?", String.class, denied.getAssessmentId()))
                .contains("AUDIT_OUTCOME_DENIED", "RISK_CONTROL_DENIED");
        place(PlaceBlockRequest.newBuilder().setCounterparty(CounterpartyIdentifier.newBuilder()
                .setKind(CounterpartyKind.COUNTERPARTY_KIND_TAX_ID).setValue("21133352")), BlockEffect.BLOCK_EFFECT_STEP_UP);
        var held = pay(payment(newUser(), newUser(), 1_000, IBANS[7]).toBuilder().setBeneficiaryTaxId("21133352").build());
        assertThat(held.getDecision()).isEqualTo(P_HOLD);
        assertThat(signals(held)).isEqualTo("ACTIVE_BLOCK:HOLD");
        assertThat(jdbc.queryForObject("SELECT cardinality(applied_blocks) FROM anti_fraud.payment_assessments WHERE assessment_id = ?::uuid",
                Integer.class, held.getAssessmentId())).isEqualTo(1);
    }

    @Test void oneDecisionPerRevisionWithNoRawIdentifiersStored() {
        var request = payment(newUser(), newUser(), 1_000, IBANS[0]);
        var assessed = pay(request);
        assertThat(pay(request)).isEqualTo(assessed);
        // The payment service repeats a submit whose reply was lost, with the time of the new attempt.
        assertThat(pay(request.toBuilder().setRequestedAt(ProtoTime.timestamp(now.get().minusSeconds(2))).build())).isEqualTo(assessed);
        failure(() -> pay(request.toBuilder().setAmountMinor(1_001).build()), Status.Code.ALREADY_EXISTS, "IDEMPOTENCY_CONFLICT");
        failure(() -> pay(request.toBuilder().setIdempotencyKey(newUser()).build()), Status.Code.ALREADY_EXISTS,
                "PAYMENT_REVISION_ALREADY_ASSESSED");
        var fresh = request.toBuilder().setIdempotencyKey(newUser()).setPaymentRevision(2);
        assertThat(pay(fresh.clone().build()).getPaymentRevision()).isEqualTo(2);
        var invalid = request.toBuilder().setIdempotencyKey(newUser()).setPaymentRevision(3);
        for (var bad : List.of(invalid.clone().setRequestedAt(ProtoTime.timestamp(now.get().minusSeconds(61))),
                invalid.clone().setContentHash("not-a-hash"), invalid.clone().setAmountMinor(0), invalid.clone().setCurrency("hryvnia"), invalid.clone().setCurrency("980"), invalid.clone().setCurrency("ZZZ"), invalid.clone().setCurrency(""),
                invalid.clone().setClientId("client-1"), invalid.clone().setBeneficiaryTaxId("12"), invalid.clone().clearRequestedAt()))
            failure(() -> pay(bad.build()), Status.Code.INVALID_ARGUMENT, "INVALID_REQUEST");
        failure(() -> payments(operatorChannel).assessPaymentRisk(invalid.build()), Status.Code.PERMISSION_DENIED, "WORKLOAD_ACCESS_DENIED");
        assertThat(jdbc.queryForList("SELECT t::text FROM anti_fraud.payment_assessments t", String.class))
                .allSatisfy(row -> assertThat(row).doesNotContain("26007233566001", "14360570"));
    }

    @Test void dispatchIsBoundToTheOriginalAssessmentAndLegacyRecoveryRequiresOneExactMatch() {
        var request = payment(newUser(), newUser(), 5_000, IBANS[1]);
        var original = pay(request);
        var check = dispatch(request, original);
        var result = payments(paymentChannel).checkPaymentDispatch(check);
        assertThat(result.getAllowed()).isTrue();
        assertThat(result.getPaymentId()).isEqualTo(request.getPaymentId());
        assertThat(result.getClientId()).isEqualTo(request.getClientId());
        assertThat(result.getAssessmentId()).isEqualTo(original.getAssessmentId());
        assertThat(result.getContentHash()).isEqualTo(request.getContentHash());
        assertThat(ProtoTime.instant(result.getCheckedAt())).isEqualTo(now.get());
        assertThat(payments(paymentChannel).checkPaymentDispatch(check)).isEqualTo(result);
        var legacy = check.toBuilder().clearAssessmentId().build();
        assertThat(payments(paymentChannel).checkPaymentDispatch(legacy)).isEqualTo(result);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM anti_fraud.payment_assessments", Integer.class)).isOne();
        failure(() -> payments(operatorChannel).checkPaymentDispatch(check), Status.Code.PERMISSION_DENIED, "WORKLOAD_ACCESS_DENIED");
        failure(() -> payments(paymentChannel).checkPaymentDispatch(check.toBuilder().clearContentHash().build()),
                Status.Code.INVALID_ARGUMENT, "INVALID_REQUEST");
        for (var mismatch : List.of(check.toBuilder().setClientId(newUser()), check.toBuilder().setPaymentId(newUser()),
                check.toBuilder().setContentHash("0".repeat(64)), check.toBuilder().clearBeneficiaryAccount(),
                check.toBuilder().setBeneficiaryTaxId("21133352"), check.toBuilder().setAssessmentId(newUser()),
                legacy.toBuilder().setContentHash("0".repeat(64))))
            failure(() -> payments(paymentChannel).checkPaymentDispatch(mismatch.build()), Status.Code.NOT_FOUND, "ASSESSMENT_NOT_FOUND");

        // Include denied revisions in ambiguity detection, even when only one revision would allow sending.
        place(PlaceBlockRequest.newBuilder().setUserId(request.getUserId()), BlockEffect.BLOCK_EFFECT_DENY);
        var next = pay(request.toBuilder().setPaymentRevision(2).setIdempotencyKey(newUser()).build());
        assertThat(next.getDecision()).isEqualTo(P_DENY);
        assertThat(payments(paymentChannel).checkPaymentDispatch(dispatch(request, next)).getAllowed()).isFalse();
        failure(() -> payments(paymentChannel).checkPaymentDispatch(legacy), Status.Code.NOT_FOUND, "ASSESSMENT_NOT_FOUND");
        now.updateAndGet(t -> t.plus(Duration.ofDays(2)));
        assertThat(payments(paymentChannel).checkPaymentDispatch(check).getAllowed()).isTrue();
        assertThat(payments(paymentChannel).checkPaymentDispatch(dispatch(request, next)).getAllowed()).isFalse();
    }

    @Test void dispatchChecksBlocksAfterClearanceAndNeverCachesItsAnswer() {
        var request = payment(newUser(), newUser(), 5_000, IBANS[0]);
        var check = dispatch(request, pay(request));
        var stub = payments(paymentChannel);
        assertThat(stub.checkPaymentDispatch(check).getAllowed()).isTrue();
        now.updateAndGet(t -> t.plus(Duration.ofDays(3)));
        place(PlaceBlockRequest.newBuilder().setCounterparty(account(IBANS[0])), BlockEffect.BLOCK_EFFECT_DENY);
        assertThat(stub.checkPaymentDispatch(check).getAllowed()).isFalse();
        assertThat(jdbc.queryForObject("SELECT payload FROM anti_fraud.audit_outbox WHERE payload::jsonb->>'action'='PAYMENT_DISPATCH_CHECKED' AND payload::jsonb->>'reasonCode'='ACTIVE_BLOCK'", String.class))
                .contains("AUDIT_OUTCOME_DENIED", check.getAssessmentId()).doesNotContain(IBANS[0], request.getBeneficiaryTaxId(), request.getContentHash());
        now.updateAndGet(t -> t.plus(Duration.ofDays(1)));
        assertThat(stub.checkPaymentDispatch(check).getAllowed()).isTrue();
        place(PlaceBlockRequest.newBuilder().setUserId(request.getUserId()), BlockEffect.BLOCK_EFFECT_STEP_UP);
        assertThat(stub.checkPaymentDispatch(check).getAllowed()).isFalse();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM anti_fraud.payment_assessments", Integer.class)).isOne();
    }

    @Test void releaseOnlyCoversTheStepUpBlocksReviewedByTheAnalyst() {
        var request = payment(newUser(), newUser(), 5_000, IBANS[3]);
        place(PlaceBlockRequest.newBuilder().setUserId(request.getUserId()), BlockEffect.BLOCK_EFFECT_STEP_UP);
        var held = pay(request);
        var check = dispatch(request, held);
        assertThat(payments(paymentChannel).checkPaymentDispatch(check).getAllowed()).isFalse();
        control(operatorChannel).resolvePaymentReview(resolve(held, ReviewOutcome.REVIEW_OUTCOME_RELEASE, AssessmentLabel.ASSESSMENT_LABEL_LEGITIMATE));
        assertThat(payments(paymentChannel).checkPaymentDispatch(check).getAllowed()).isTrue();
        place(PlaceBlockRequest.newBuilder().setCounterparty(CounterpartyIdentifier.newBuilder()
                .setKind(CounterpartyKind.COUNTERPARTY_KIND_TAX_ID).setValue(request.getBeneficiaryTaxId())), BlockEffect.BLOCK_EFFECT_STEP_UP);
        assertThat(payments(paymentChannel).checkPaymentDispatch(check).getAllowed()).isFalse();
    }

    @Test void dispatchCatchesLateSecurityReportsAndRiskyLoginsEvenWhenTheOriginalDecisionEnteredHistory() {
        var first = payment(newUser(), newUser(), 5_000, IBANS[4]);
        var firstCheck = dispatch(first, pay(first));
        var second = payment(newUser(), newUser(), 5_000, IBANS[5]);
        var secondCheck = dispatch(second, pay(second));
        now.updateAndGet(t -> t.plusSeconds(5));
        securityChange(first.getUserId(), SecurityEventType.SECURITY_EVENT_TYPE_CONTACT_CHANGED);
        assertThat(payments(paymentChannel).checkPaymentDispatch(firstCheck).getAllowed()).isFalse();
        for (int i = 1; i <= 3; i++) assess(request(second.getUserId(), "198.51.100." + i));
        assertThat(payments(paymentChannel).checkPaymentDispatch(secondCheck).getAllowed()).isFalse();
    }

    @Test void releaseDoesNotClearASecondReportOfTheSameRiskOrAnExpiredHold() {
        var request = payment(newUser(), newUser(), 5_000, IBANS[6]);
        securityChange(request.getUserId(), SecurityEventType.SECURITY_EVENT_TYPE_CONTACT_CHANGED);
        var held = pay(request);
        var check = dispatch(request, held);
        control(operatorChannel).resolvePaymentReview(resolve(held, ReviewOutcome.REVIEW_OUTCOME_RELEASE, AssessmentLabel.ASSESSMENT_LABEL_LEGITIMATE));
        assertThat(payments(paymentChannel).checkPaymentDispatch(check).getAllowed()).isTrue();
        now.updateAndGet(t -> t.plusSeconds(10));
        securityChange(request.getUserId(), SecurityEventType.SECURITY_EVENT_TYPE_CREDENTIAL_SET);
        assertThat(payments(paymentChannel).checkPaymentDispatch(check).getAllowed()).isFalse();
        var expired = payment(newUser(), request.getUserId(), 5_000, IBANS[7]);
        var expiredCheck = dispatch(expired, pay(expired));
        now.updateAndGet(t -> t.plus(Duration.ofDays(5)));
        assertThat(payments(paymentChannel).checkPaymentDispatch(expiredCheck).getAllowed()).isFalse();
        assertThat(payments(paymentChannel).checkPaymentDispatch(check).getAllowed()).isTrue();
    }

    private static CheckPaymentDispatchRequest dispatch(AssessPaymentRiskRequest request, PaymentRiskAssessment assessment) {
        return CheckPaymentDispatchRequest.newBuilder().setAssessmentId(assessment.getAssessmentId()).setClientId(request.getClientId())
                .setPaymentId(request.getPaymentId()).setContentHash(request.getContentHash())
                .setBeneficiaryAccount(request.getBeneficiaryAccount()).setBeneficiaryTaxId(request.getBeneficiaryTaxId()).build();
    }

    @Test void analystsLabelAuthenticationDecisions() {
        var decision = assess(request(newUser(), "198.51.100.1"));
        control(operatorChannel).labelAuthenticationDecision(LabelAuthenticationDecisionRequest.newBuilder()
                .setDecisionId(decision.getDecisionId()).setEmployeeId(EMPLOYEE).setLabel(AssessmentLabel.ASSESSMENT_LABEL_CONFIRMED_FRAUD)
                .setCaseReference("ATO-2026-3").build());
        assertThat(jdbc.queryForObject("SELECT assessment_kind || ' ' || label FROM anti_fraud.assessment_labels", String.class))
                .isEqualTo("AUTHENTICATION CONFIRMED_FRAUD");
        failure(() -> control(operatorChannel).labelAuthenticationDecision(LabelAuthenticationDecisionRequest.newBuilder()
                .setDecisionId(newUser()).setEmployeeId(EMPLOYEE).setLabel(AssessmentLabel.ASSESSMENT_LABEL_LEGITIMATE)
                .setCaseReference("ATO-2026-4").build()), Status.Code.NOT_FOUND, "ASSESSMENT_NOT_FOUND");
    }

    private AssessPaymentRiskRequest payment(String client, String user, long amount, String iban) {
        byte[] hash = new byte[32];
        ThreadLocalRandom.current().nextBytes(hash);
        return AssessPaymentRiskRequest.newBuilder().setIdempotencyKey(newUser()).setClientId(client).setUserId(user).setPaymentId(newUser())
                .setPaymentRevision(1).setContentHash(HexFormat.of().formatHex(hash)).setRequestedAt(ProtoTime.timestamp(now.get()))
                .setAmountMinor(amount).setCurrency("UAH").setPaymentType("DOMESTIC").setBeneficiaryAccount(iban).setBeneficiaryTaxId("14360570")
                .build();
    }

    private PaymentRiskAssessment pay(AssessPaymentRiskRequest request) {
        return payments(paymentChannel).assessPaymentRisk(request);
    }

    private void securityChange(String user, SecurityEventType type) {
        SecurityEventServiceGrpc.newBlockingStub(authChannel).withDeadlineAfter(5, TimeUnit.SECONDS).recordSecurityEvent(
                RecordSecurityEventRequest.newBuilder().setEventId(newUser()).setUserId(user).setType(type)
                        .setOccurredAt(ProtoTime.timestamp(now.get().minus(Duration.ofHours(1)))).build());
    }

    private void place(PlaceBlockRequest.Builder subject, BlockEffect effect) {
        control(operatorChannel).placeBlock(subject.setIdempotencyKey(newUser()).setEmployeeId(EMPLOYEE).setEffect(effect)
                .setExpiresAt(ProtoTime.timestamp(now.get().plus(Duration.ofDays(1)))).setCaseReference("FRAUD-9").build());
    }

    private ResolvePaymentReviewRequest resolve(PaymentRiskAssessment held, ReviewOutcome outcome, AssessmentLabel label) {
        return ResolvePaymentReviewRequest.newBuilder().setAssessmentId(held.getAssessmentId()).setEmployeeId(EMPLOYEE).setOutcome(outcome)
                .setLabel(label).setCaseReference("REVIEW-" + held.getAssessmentId().substring(0, 8)).build();
    }

    private String signals(PaymentRiskAssessment assessment) {
        return jdbc.queryForObject("SELECT array_to_string(signals, ',') FROM anti_fraud.payment_assessments WHERE assessment_id = ?::uuid",
                String.class, assessment.getAssessmentId());
    }

    private static CounterpartyIdentifier account(String iban) {
        return CounterpartyIdentifier.newBuilder().setKind(CounterpartyKind.COUNTERPARTY_KIND_ACCOUNT).setValue(iban).build();
    }

    private static PaymentRiskServiceGrpc.PaymentRiskServiceBlockingStub payments(ManagedChannel channel) {
        return PaymentRiskServiceGrpc.newBlockingStub(channel).withDeadlineAfter(5, TimeUnit.SECONDS);
    }
}
