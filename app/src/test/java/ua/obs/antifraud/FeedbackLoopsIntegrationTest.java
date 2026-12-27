package ua.obs.antifraud;

import static org.assertj.core.api.Assertions.*;

import io.grpc.ManagedChannel;
import io.grpc.Status;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import ua.obs.antifraud.api.v1.AssessAuthenticationRiskRequest;
import ua.obs.antifraud.api.v1.AssessAuthenticationRiskResponse;
import ua.obs.antifraud.api.v1.AuthenticationOutcome;
import ua.obs.antifraud.api.v1.AuthenticationRiskServiceGrpc;
import ua.obs.antifraud.api.v1.BlockEffect;
import ua.obs.antifraud.api.v1.CounterpartyIdentifier;
import ua.obs.antifraud.api.v1.CounterpartyKind;
import ua.obs.antifraud.api.v1.LiftBlockRequest;
import ua.obs.antifraud.api.v1.ListBlocksRequest;
import ua.obs.antifraud.api.v1.PlaceBlockRequest;
import ua.obs.antifraud.api.v1.RecordSecurityEventRequest;
import ua.obs.antifraud.api.v1.ReportAuthenticationOutcomeRequest;
import ua.obs.antifraud.api.v1.ReportAuthenticationOutcomeResponse;
import ua.obs.antifraud.api.v1.SecurityEventServiceGrpc;
import ua.obs.antifraud.api.v1.SecurityEventType;
import ua.obs.antifraud.interfaces.grpc.ProtoTime;

/** Outcomes and security events feeding back into decisions, and watchlists placed by operators. */
class FeedbackLoopsIntegrationTest extends IntegrationTestSupport {
    static final String EMPLOYEE = "7d4f3c52-8b2e-4e0a-9c6f-1a2b3c4d5e6f";

    @Test void failingSecondFactorsAfterCorrectPasswordsBlockTheAccountUntilAnOperatorLiftsIt() {
        String user = newUser();
        var first = request(user, "198.51.100.1");
        var firstDecision = assess(first);
        assertThat(report(first, firstDecision, AuthenticationOutcome.AUTHENTICATION_OUTCOME_SECOND_FACTOR_REJECTED).getProtectionBlockId()).isEmpty();
        report(first, firstDecision, AuthenticationOutcome.AUTHENTICATION_OUTCOME_SECOND_FACTOR_REJECTED);
        // A successful second factor shows the customer is present: failures before it no longer count.
        var second = request(user, "198.51.100.2");
        report(second, assess(second), AuthenticationOutcome.AUTHENTICATION_OUTCOME_SECOND_FACTOR_VERIFIED);
        now.updateAndGet(t -> t.plusSeconds(1));
        for (int i = 3; i <= 4; i++) {
            var attempt = request(user, "198.51.100." + i);
            assertThat(report(attempt, assess(attempt), AuthenticationOutcome.AUTHENTICATION_OUTCOME_SECOND_FACTOR_EXHAUSTED)
                    .getProtectionBlockId()).isEmpty();
        }
        var fifth = request(user, "198.51.100.5");
        var protection = report(fifth, assess(fifth), AuthenticationOutcome.AUTHENTICATION_OUTCOME_SECOND_FACTOR_REJECTED).getProtectionBlockId();
        assertThat(protection).isNotEmpty();

        now.updateAndGet(t -> t.plus(Duration.ofMinutes(11)));
        var blocked = assess(request(user, "198.51.100.6"));
        assertThat(blocked.getDecision()).isEqualTo(DENY);
        assertThat(blocked.getReasonCode()).isEqualTo("RISK_CONTROL_DENIED");
        var listed = control(operatorChannel).listBlocks(ListBlocksRequest.newBuilder().setEmployeeId(EMPLOYEE).setUserId(user).build())
                .getBlocks(0);
        assertThat(listed.getBlockId()).isEqualTo(protection);
        assertThat(listed.getPlacedByPolicy()).isEqualTo("SECOND_FACTOR_FAILURES");
        assertThat(listed.getPlacedByEmployeeId()).isEmpty();
        assertThat(listed.getCaseReference()).startsWith("AUTO:SECOND_FACTOR_FAILURES:");

        control(operatorChannel).liftBlock(LiftBlockRequest.newBuilder().setBlockId(protection).setEmployeeId(EMPLOYEE)
                .setCaseReference("CALL-2026-17").build());
        assertThat(assess(request(user, "198.51.100.7")).getDecision()).isEqualTo(ALLOW);
    }

    @Test void outcomeReportsAreBoundToTheirDecisionAndIdempotent() {
        var attempt = request(newUser(), "198.51.100.1");
        var decision = assess(attempt);
        var report = outcome(attempt, decision, AuthenticationOutcome.AUTHENTICATION_OUTCOME_SECOND_FACTOR_REJECTED);
        assertThat(outcomes(authChannel).reportAuthenticationOutcome(report)).isEqualTo(outcomes(authChannel).reportAuthenticationOutcome(report));
        assertThat(jdbc.queryForObject("SELECT payload FROM anti_fraud.audit_outbox WHERE payload::jsonb->>'action'='AUTHENTICATION_SECOND_FACTOR_REJECTED_REPORTED'", String.class))
                .contains("AUDIT_OUTCOME_SUCCESS").doesNotContain("reasonCode");
        failure(() -> outcomes(authChannel).reportAuthenticationOutcome(report.toBuilder()
                .setOutcome(AuthenticationOutcome.AUTHENTICATION_OUTCOME_SECOND_FACTOR_VERIFIED).build()), Status.Code.ALREADY_EXISTS,
                "IDEMPOTENCY_CONFLICT");
        var fresh = report.toBuilder().setIdempotencyKey(newUser());
        failure(() -> outcomes(authChannel).reportAuthenticationOutcome(fresh.clone().setDecisionId(newUser()).build()), Status.Code.NOT_FOUND,
                "DECISION_NOT_FOUND");
        failure(() -> outcomes(authChannel).reportAuthenticationOutcome(fresh.clone().setUserId(newUser()).build()), Status.Code.NOT_FOUND,
                "DECISION_NOT_FOUND");
        failure(() -> outcomes(authChannel).reportAuthenticationOutcome(fresh.clone()
                .setOccurredAt(ProtoTime.timestamp(now.get().minusSeconds(10))).build()), Status.Code.INVALID_ARGUMENT, "INVALID_REQUEST");
        failure(() -> outcomes(authChannel).reportAuthenticationOutcome(fresh.clone()
                .setOutcome(AuthenticationOutcome.AUTHENTICATION_OUTCOME_UNSPECIFIED).build()), Status.Code.INVALID_ARGUMENT, "INVALID_REQUEST");
        failure(() -> outcomes(operatorChannel).reportAuthenticationOutcome(fresh.build()), Status.Code.PERMISSION_DENIED,
                "WORKLOAD_ACCESS_DENIED");
    }

    @Test void aContactPhoneChangedToAWatchlistedNumberBlocksTheCustomer() {
        control(operatorChannel).placeBlock(PlaceBlockRequest.newBuilder().setIdempotencyKey(newUser()).setEmployeeId(EMPLOYEE)
                .setCounterparty(CounterpartyIdentifier.newBuilder().setKind(CounterpartyKind.COUNTERPARTY_KIND_PHONE).setValue("+380671234567"))
                .setEffect(BlockEffect.BLOCK_EFFECT_DENY).setExpiresAt(ProtoTime.timestamp(now.get().plus(Duration.ofDays(30))))
                .setCaseReference("MULE-PHONES-12").build());
        String user = newUser();
        var event = RecordSecurityEventRequest.newBuilder().setEventId(newUser()).setUserId(user)
                .setType(SecurityEventType.SECURITY_EVENT_TYPE_CONTACT_CHANGED).setOccurredAt(ProtoTime.timestamp(now.get().minusSeconds(30)))
                .setNewPhone("067 123 45 67").build();
        var recorded = events(authChannel).recordSecurityEvent(event);
        assertThat(recorded.getProtectionBlockId()).isNotEmpty();
        assertThat(events(authChannel).recordSecurityEvent(event)).isEqualTo(recorded);
        failure(() -> events(authChannel).recordSecurityEvent(event.toBuilder().setType(SecurityEventType.SECURITY_EVENT_TYPE_CREDENTIAL_SET)
                .clearNewPhone().build()), Status.Code.ALREADY_EXISTS, "IDEMPOTENCY_CONFLICT");
        var denied = assess(request(user, "198.51.100.1"));
        assertThat(denied.getDecision()).isEqualTo(DENY);
        assertThat(denied.getReasonCode()).isEqualTo("RISK_CONTROL_DENIED");
        assertThat(jdbc.queryForList("SELECT t::text FROM anti_fraud.security_events t", String.class))
                .allSatisfy(row -> assertThat(row).doesNotContain("671234567"));

        var other = event.toBuilder().setEventId(newUser()).setUserId(newUser());
        failure(() -> events(authChannel).recordSecurityEvent(other.clone().setType(SecurityEventType.SECURITY_EVENT_TYPE_CREDENTIAL_SET).build()),
                Status.Code.INVALID_ARGUMENT, "INVALID_REQUEST");
        failure(() -> events(authChannel).recordSecurityEvent(other.clone().setNewPhone("12345").build()), Status.Code.INVALID_ARGUMENT,
                "INVALID_REQUEST");
        failure(() -> events(authChannel).recordSecurityEvent(other.clone()
                .setOccurredAt(ProtoTime.timestamp(now.get().minus(Duration.ofDays(31)))).build()), Status.Code.INVALID_ARGUMENT, "INVALID_REQUEST");
        failure(() -> events(operatorChannel).recordSecurityEvent(other.build()), Status.Code.PERMISSION_DENIED, "WORKLOAD_ACCESS_DENIED");
    }

    @Test void watchlistEntriesAreCheckedFingerprintedAndFoundByAnySpelling() {
        var place = PlaceBlockRequest.newBuilder().setIdempotencyKey(newUser()).setEmployeeId(EMPLOYEE).setEffect(BlockEffect.BLOCK_EFFECT_DENY)
                .setExpiresAt(ProtoTime.timestamp(now.get().plus(Duration.ofDays(30)))).setCaseReference("MULE-ACCOUNTS-3");
        failure(() -> control(operatorChannel).placeBlock(place.clone().setCounterparty(identifier(CounterpartyKind.COUNTERPARTY_KIND_ACCOUNT,
                "UA223223130000026007233566001")).build()), Status.Code.INVALID_ARGUMENT, "INVALID_REQUEST");
        failure(() -> control(operatorChannel).placeBlock(place.clone().setCounterparty(identifier(CounterpartyKind.COUNTERPARTY_KIND_TAX_ID,
                "14360571")).build()), Status.Code.INVALID_ARGUMENT, "INVALID_REQUEST");
        var placed = control(operatorChannel).placeBlock(place.clone().setCounterparty(identifier(CounterpartyKind.COUNTERPARTY_KIND_ACCOUNT,
                "UA213223130000026007233566001")).build());
        assertThat(placed.getCounterparty().getKind()).isEqualTo(CounterpartyKind.COUNTERPARTY_KIND_ACCOUNT);
        assertThat(placed.getCounterparty().getHint()).isEqualTo("UA…6001");
        var found = control(operatorChannel).listBlocks(ListBlocksRequest.newBuilder().setEmployeeId(EMPLOYEE)
                .setCounterparty(identifier(CounterpartyKind.COUNTERPARTY_KIND_ACCOUNT, "ua21 3223 1300 0002 6007 2335 6600 1")).build());
        assertThat(found.getBlocksList()).extracting(block -> block.getBlockId()).containsExactly(placed.getBlockId());
        assertThat(control(operatorChannel).listBlocks(ListBlocksRequest.newBuilder().setEmployeeId(EMPLOYEE)
                .setCounterparty(identifier(CounterpartyKind.COUNTERPARTY_KIND_TAX_ID, "21133352")).build()).getBlocksList()).isEmpty();
        assertThat(jdbc.queryForList("SELECT t::text FROM anti_fraud.risk_blocks t", String.class))
                .allSatisfy(row -> assertThat(row).doesNotContain("26007233566001"));
    }

    private ReportAuthenticationOutcomeResponse report(AssessAuthenticationRiskRequest attempt, AssessAuthenticationRiskResponse decision,
            AuthenticationOutcome type) {
        return outcomes(authChannel).reportAuthenticationOutcome(outcome(attempt, decision, type));
    }

    private ReportAuthenticationOutcomeRequest outcome(AssessAuthenticationRiskRequest attempt, AssessAuthenticationRiskResponse decision,
            AuthenticationOutcome type) {
        return ReportAuthenticationOutcomeRequest.newBuilder().setIdempotencyKey(newUser()).setDecisionId(decision.getDecisionId())
                .setUserId(attempt.getUserId()).setAuthenticationAttemptId(attempt.getAuthenticationAttemptId()).setOutcome(type)
                .setOccurredAt(ProtoTime.timestamp(now.get())).build();
    }

    private static CounterpartyIdentifier identifier(CounterpartyKind kind, String value) {
        return CounterpartyIdentifier.newBuilder().setKind(kind).setValue(value).build();
    }

    private static AuthenticationRiskServiceGrpc.AuthenticationRiskServiceBlockingStub outcomes(ManagedChannel channel) {
        return AuthenticationRiskServiceGrpc.newBlockingStub(channel).withDeadlineAfter(5, TimeUnit.SECONDS);
    }

    private static SecurityEventServiceGrpc.SecurityEventServiceBlockingStub events(ManagedChannel channel) {
        return SecurityEventServiceGrpc.newBlockingStub(channel).withDeadlineAfter(5, TimeUnit.SECONDS);
    }
}
