package ua.obs.antifraud;

import static org.assertj.core.api.Assertions.*;

import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.NettyChannelBuilder;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import ua.obs.antifraud.api.v1.*;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.network.IpAddress;
import ua.obs.antifraud.domain.policy.AttemptHistory;
import ua.obs.antifraud.domain.policy.VelocityQuery;
import ua.obs.antifraud.domain.policy.VelocitySnapshot;
import ua.obs.antifraud.interfaces.grpc.ProtoTime;

/** The authentication risk contract: decisions, velocity rules, idempotency, concurrency and transport security. */
class AuthenticationRiskIntegrationTest extends IntegrationTestSupport {
    @Autowired AttemptHistory history;
    @org.springframework.test.context.bean.override.mockito.MockitoSpyBean ua.obs.antifraud.application.AssessmentTelemetry telemetry;

    @Test void returnsBoundDecisionWithFreshExpiryAndIdempotentReplay() {
        var request = request(USER, "198.51.100.1");
        var response = assess(request);
        assertThat(response.getDecision()).isEqualTo(ALLOW);
        assertThat(response.getReasonCode()).isEqualTo("BASELINE_RISK_ACCEPTED");
        assertThat(response.getUserId()).isEqualTo(USER);
        assertThat(response.getAuthenticationAttemptId()).isEqualTo(request.getAuthenticationAttemptId());
        assertThat(UUID.fromString(response.getDecisionId()).version()).isEqualTo(7);
        assertThat(ProtoTime.instant(response.getValidUntil())).isEqualTo(now.get().plusSeconds(300));
        assertThat(response.getRequiredAssurancePolicy()).isEmpty();
        now.updateAndGet(t -> t.plusSeconds(299));
        assertThat(assess(request)).isEqualTo(response);
        assertThat(count()).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM anti_fraud.audit_outbox WHERE payload::jsonb->>'action'='AUTHENTICATION_RISK_ASSESSED'",Long.class)).isEqualTo(1);
    }

    @Test void telemetryFailureAfterCommitDoesNotInventFailedAssessment() {
        org.mockito.Mockito.doThrow(new IllegalStateException("telemetry unavailable")).when(telemetry).issued(org.mockito.ArgumentMatchers.any());
        failure(() -> assess(request(USER,"198.51.100.1")),Status.Code.INTERNAL,"RISK_ASSESSMENT_FAILED");
        assertThat(count()).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM anti_fraud.audit_outbox",Long.class)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT payload FROM anti_fraud.audit_outbox",String.class)).contains("AUDIT_OUTCOME_SUCCESS").doesNotContain("AUDIT_OUTCOME_FAILED");
    }

    @Test void adapterValidationBeforeAssessmentWritesOneDeniedFact() {
        failure(() -> assess(AssessAuthenticationRiskRequest.getDefaultInstance()),Status.Code.INVALID_ARGUMENT,"INVALID_REQUEST");
        assertThat(count()).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM anti_fraud.audit_outbox WHERE payload::jsonb->>'outcome'='AUDIT_OUTCOME_DENIED'",Long.class)).isEqualTo(1);
    }

    @Test void auditInsertFailureCannotCommitRiskAssessmentAndRecordsFailureOnce() {
        jdbc.execute("ALTER TABLE anti_fraud.audit_outbox ADD CONSTRAINT reject_assessment_audit CHECK (payload::jsonb->>'outcome'<>'AUDIT_OUTCOME_SUCCESS') NOT VALID");
        try {
            failure(() -> assess(request(USER,"198.51.100.1")),Status.Code.UNAVAILABLE,"RISK_STORE_UNAVAILABLE");
            assertThat(count()).isZero();
            assertThat(jdbc.queryForObject("SELECT count(*) FROM anti_fraud.audit_outbox",Long.class)).isEqualTo(1);
            assertThat(jdbc.queryForObject("SELECT payload FROM anti_fraud.audit_outbox",String.class)).contains("AUDIT_OUTCOME_FAILED").doesNotContain("integration-test-agent","device-42");
        } finally { jdbc.execute("ALTER TABLE anti_fraud.audit_outbox DROP CONSTRAINT reject_assessment_audit"); }
    }

    @Test void recordsAnExplainableAuditRowWithoutRawSignals() {
        assess(request(USER, "2001:db8:1:2:aaaa::1"));
        assess(request(USER, "2001:db8:1:2:bbbb::1"));
        var stepUp = assess(request(USER, "2001:db8:1:2:cccc::1"));
        var row = jdbc.queryForMap("""
                SELECT host(client_ip) AS ip, client_network::text AS network, decision, reason_code, required_assurance_policy,
                       array_to_string(signals, ',') AS signals, policy_revision
                  FROM anti_fraud.authentication_assessments WHERE decision_id = ?::uuid
                """, stepUp.getDecisionId());
        assertThat(row).containsEntry("ip", "2001:db8:1:2:cccc::1").containsEntry("network", "2001:db8:1:2::/64")
                .containsEntry("decision", "STEP_UP").containsEntry("reason_code", "AUTHENTICATION_ASSURANCE_REQUIRED")
                .containsEntry("required_assurance_policy", "customer-login-mfa-v1")
                .containsEntry("signals", "USER_VELOCITY:STEP_UP");
        assertThat((String)row.get("policy_revision")).matches("[0-9a-f]{16}");
        assertThat(jdbc.queryForList("SELECT t::text FROM anti_fraud.authentication_assessments t", String.class))
                .allSatisfy(text -> assertThat(text).doesNotContain("integration-test-agent", "device-42"));
    }

    @Test void stepsUpThenDeniesOneCustomerAcrossNetworksAndForgetsAfterTheWindow() {
        assertThat(assess(request(USER, "198.51.100.1")).getDecision()).isEqualTo(ALLOW);
        assertThat(assess(request(USER, "198.51.100.2")).getDecision()).isEqualTo(ALLOW);
        var stepped = assess(request(USER, "198.51.100.3"));
        assertThat(stepped.getDecision()).isEqualTo(STEP_UP);
        assertThat(stepped.getRequiredAssurancePolicy()).isEqualTo("customer-login-mfa-v1");
        assess(request(USER, "198.51.100.4"));
        assess(request(USER, "198.51.100.5"));
        var denied = assess(request(USER, "198.51.100.6"));
        assertThat(denied.getDecision()).isEqualTo(DENY);
        assertThat(denied.getReasonCode()).isEqualTo("AUTHENTICATION_VELOCITY_DENIED");
        assertThat(jdbc.queryForObject("SELECT payload FROM anti_fraud.audit_outbox WHERE payload::jsonb->>'action'='AUTHENTICATION_RISK_DENIED' AND payload::jsonb->'resource'->>'id'=?", String.class, denied.getDecisionId()))
                .contains("AUDIT_OUTCOME_DENIED", "AUTHENTICATION_VELOCITY_DENIED");
        assertThat(denied.getRequiredAssurancePolicy()).isEmpty();
        assertThat(signals(denied)).isEqualTo("USER_VELOCITY:DENY");
        now.updateAndGet(t -> t.plusSeconds(601));
        assertThat(assess(request(USER, "198.51.100.6")).getDecision()).isEqualTo(ALLOW);
    }

    @Test void deniesCredentialStuffingFromOneNetworkBelowItsVolumeLimit() {
        double before = meters.counter("antifraud.signals", "signal", "NETWORK_ACCOUNT_FAN_OUT", "outcome", "DENY").count();
        List<AuthenticationRiskDecision> decisions = new ArrayList<>();
        for (int i = 0; i < 5; i++) decisions.add(assess(request(newUser(), "198.51.100.99")).getDecision());
        assertThat(decisions).containsExactly(ALLOW, ALLOW, STEP_UP, STEP_UP, DENY);
        var denied = jdbc.queryForObject("""
                SELECT array_to_string(signals, ',') FROM anti_fraud.authentication_assessments WHERE decision = 'DENY'
                """, String.class);
        assertThat(denied).isEqualTo("NETWORK_VELOCITY:STEP_UP,NETWORK_ACCOUNT_FAN_OUT:DENY");
        assertThat(meters.counter("antifraud.signals", "signal", "NETWORK_ACCOUNT_FAN_OUT", "outcome", "DENY").count()).isEqualTo(before + 1);
        // A network that sees one returning customer is not fan-out.
        var regular = newUser();
        assess(request(regular, "198.51.100.100"));
        assertThat(assess(request(regular, "198.51.100.100")).getDecision()).isEqualTo(ALLOW);
    }

    @Test void countsIpv6VelocityPerSlash64SoAddressRotationDoesNotEvadeIt() {
        String first = newUser();
        String second = newUser();
        List<AuthenticationRiskDecision> decisions = new ArrayList<>();
        for (int i = 1; i <= 8; i++) {
            decisions.add(assess(request(i % 2 == 1 ? first : second, "2001:db8:1:2:" + Integer.toHexString(i * 4099) + "::" + i)).getDecision());
        }
        assertThat(decisions.getFirst()).isEqualTo(ALLOW);
        assertThat(decisions.get(3)).isEqualTo(STEP_UP);
        assertThat(decisions.getLast()).isEqualTo(DENY);
        assertThat(jdbc.queryForObject("SELECT count(DISTINCT client_ip) FROM anti_fraud.authentication_assessments", Integer.class)).isEqualTo(8);
        var denied = jdbc.queryForObject("""
                SELECT reason_code || ' ' || array_to_string(signals, ',') FROM anti_fraud.authentication_assessments
                 WHERE decision = 'DENY'
                """, String.class);
        assertThat(denied).isEqualTo("AUTHENTICATION_VELOCITY_DENIED USER_VELOCITY:STEP_UP,NETWORK_VELOCITY:DENY");
        assertThat(assess(request(newUser(), "2001:db8:1:2:ffff::1")).getDecision()).isEqualTo(DENY);
        assertThat(assess(request(newUser(), "2001:db8:1:3::1")).getDecision()).isEqualTo(ALLOW);
    }

    @Test void historyCountsCappedUserNetworkAndDistinctAccountActivityInsideTheWindow() {
        String user = newUser();
        Instant first = now.get();
        for (var attempt : List.of(request(user, "198.51.100.10"), request(newUser(), "198.51.100.10"), request(user, "198.51.100.10"),
                request(newUser(), "198.51.100.10"), request(user, "198.51.100.11"))) {
            assess(attempt.toBuilder().setAttemptedAt(ProtoTime.timestamp(now.get())).build());
            now.updateAndGet(t -> t.plusSeconds(1));
        }
        var network = IpAddress.parse("198.51.100.10").velocityNetwork();
        Instant everything = first.minusSeconds(1);
        assertThat(history.recent(new VelocityQuery(UserId.parse(user), network, everything, 100, 100)))
                .isEqualTo(new VelocitySnapshot(4, 5, 3));
        assertThat(history.recent(new VelocityQuery(UserId.parse(newUser()), network, everything, 100, 100)))
                .isEqualTo(new VelocitySnapshot(1, 5, 4));
        // The window start is exclusive.
        assertThat(history.recent(new VelocityQuery(UserId.parse(user), network, first, 100, 100)))
                .isEqualTo(new VelocitySnapshot(3, 4, 3));
        // Ceilings keep only the most recent rows: the user's last two, and the network's last two (user, then B).
        assertThat(history.recent(new VelocityQuery(UserId.parse(user), network, everything, 2, 2)))
                .isEqualTo(new VelocitySnapshot(3, 3, 2));
    }

    @Test void hardDeniesBlockedIpv4AndIpv6Networks() {
        for (String ip : List.of("203.0.113.0", "203.0.113.255", "2001:db8:bad::1", "2001:db8:bad:ffff::ffff")) {
            var response = assess(request(USER, ip));
            assertThat(response.getDecision()).isEqualTo(DENY);
            assertThat(response.getReasonCode()).isEqualTo("NETWORK_POLICY_DENIED");
            assertThat(response.getRequiredAssurancePolicy()).isEmpty();
        }
        assertThat(assess(request(newUser(), "2001:db8:bae::1")).getDecision()).isEqualTo(ALLOW);
    }

    @Test void normalizesIpv6AndRejectsMalformedMappedOrImpossibleAddresses() {
        assess(request(newUser(), "2001:db8::1"));
        assess(request(newUser(), "2001:0db8:0000:0000:0000:0000:0000:0001"));
        assertThat(assess(request(newUser(), "2001:DB8::1")).getDecision()).isEqualTo(STEP_UP);
        assertThat(jdbc.queryForList("SELECT DISTINCT host(client_ip) FROM anti_fraud.authentication_assessments", String.class))
                .containsExactly("2001:db8::1");
        for (String invalid : List.of("localhost", "127.1", "01.2.3.4", "256.1.1.1", "1.2.3.4:80", "1.2.3.4, 5.6.7.8",
                "fe80::1%eth0", "[::1]", "::ffff:198.51.100.1", "::ffff:c633:6401", "garbage::", "0.0.0.0", "::",
                "255.255.255.255", "224.0.0.1", "ff02::1"))
            failure(() -> assess(request(USER, invalid)), Status.Code.INVALID_ARGUMENT, "INVALID_REQUEST");
        assertThat(count()).isEqualTo(3);
    }

    @Test void rejectsRebindingUserSignalsKeyAndAttemptAndDoesNotRecount() {
        var request = request(USER, "198.51.100.1");
        assess(request);
        failure(() -> assess(request.toBuilder().setUserAgent("changed signal").build()), Status.Code.ALREADY_EXISTS, "IDEMPOTENCY_CONFLICT");
        failure(() -> assess(request.toBuilder().setDeviceReference("device-43").build()), Status.Code.ALREADY_EXISTS, "IDEMPOTENCY_CONFLICT");
        failure(() -> assess(request.toBuilder().setUserId(newUser()).build()), Status.Code.ALREADY_EXISTS, "IDEMPOTENCY_CONFLICT");
        failure(() -> assess(request.toBuilder().setIdempotencyKey(newUser()).build()), Status.Code.ALREADY_EXISTS,
                "ATTEMPT_ALREADY_ASSESSED");
        assertThat(count()).isEqualTo(1);
    }

    @Test void expiredReplayFailsClosedAndStaleOrFutureRequestsCannotConsumeCounters() {
        var request = request(USER, "198.51.100.1");
        assess(request);
        now.updateAndGet(t -> t.plusSeconds(300));
        failure(() -> assess(request), Status.Code.FAILED_PRECONDITION, "RISK_DECISION_EXPIRED");
        failure(() -> assess(request(USER, "198.51.100.1").toBuilder()
                .setAttemptedAt(ProtoTime.timestamp(now.get().minusSeconds(31))).build()), Status.Code.INVALID_ARGUMENT, "INVALID_REQUEST");
        failure(() -> assess(request(USER, "198.51.100.1").toBuilder()
                .setAttemptedAt(ProtoTime.timestamp(now.get().plusSeconds(6))).build()), Status.Code.INVALID_ARGUMENT, "INVALID_REQUEST");
        failure(() -> assess(request(USER, "198.51.100.1").toBuilder().clearAttemptedAt().build()), Status.Code.INVALID_ARGUMENT, "INVALID_REQUEST");
        failure(() -> assess(request(USER, "198.51.100.1").toBuilder().setUserId(UUID.randomUUID().toString()).build()),
                Status.Code.INVALID_ARGUMENT, "INVALID_REQUEST");
        failure(() -> assess(request(USER, "198.51.100.1").toBuilder().setClientApplicationId("").build()),
                Status.Code.INVALID_ARGUMENT, "INVALID_REQUEST");
        failure(() -> assess(request(USER, "198.51.100.1").toBuilder().setUserAgent("x".repeat(1025)).build()),
                Status.Code.INVALID_ARGUMENT, "INVALID_REQUEST");
        assertThat(count()).isEqualTo(1);
    }

    @Test void serializesConcurrentSameUserAttemptsAndThresholdsAcrossConnections() throws Exception {
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Callable<AuthenticationRiskDecision>> calls = new ArrayList<>();
            for (int i = 0; i < 12; i++) {
                var request = request(USER, "198.51.100." + (i + 1));
                calls.add(() -> assess(request).getDecision());
            }
            var outcomes = executor.invokeAll(calls).stream().map(f -> {
                try { return f.get(); } catch (Exception ex) { throw new RuntimeException(ex); }
            }).toList();
            assertThat(outcomes.stream().filter(d -> d == ALLOW).count()).isEqualTo(2);
            assertThat(outcomes.stream().filter(d -> d == STEP_UP).count()).isEqualTo(3);
            assertThat(outcomes.stream().filter(d -> d == DENY).count()).isEqualTo(7);
            assertThat(count()).isEqualTo(12);
        }
    }

    @Test void serializesConcurrentCredentialStuffingOnOneNetwork() throws Exception {
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Callable<AuthenticationRiskDecision>> calls = new ArrayList<>();
            for (int i = 0; i < 10; i++) {
                var request = request(newUser(), "2001:db8:5:5::" + (i + 1));
                calls.add(() -> assess(request).getDecision());
            }
            var outcomes = executor.invokeAll(calls).stream().map(f -> {
                try { return f.get(); } catch (Exception ex) { throw new RuntimeException(ex); }
            }).toList();
            assertThat(outcomes.stream().filter(d -> d == ALLOW).count()).isEqualTo(2);
            assertThat(outcomes.stream().filter(d -> d == STEP_UP).count()).isEqualTo(2);
            assertThat(outcomes.stream().filter(d -> d == DENY).count()).isEqualTo(6);
        }
    }

    @Test void concurrentRetriesProduceOnePersistedDecision() throws Exception {
        var request = request(USER, "198.51.100.1");
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Callable<AssessAuthenticationRiskResponse>> calls = new ArrayList<>();
            for (int i = 0; i < 16; i++) calls.add(() -> assess(request));
            var results = executor.invokeAll(calls);
            var first = results.getFirst().get();
            for (var result : results) assertThat(result.get()).isEqualTo(first);
            assertThat(count()).isEqualTo(1);
        }
    }

    @Test void requiresAuthorizedMtlsIdentityAndExposesOnlyHealthOverHttp() throws Exception {
        var denied = channel(tls.denied);
        try {
            failure(() -> stub(denied).assessAuthenticationRisk(request(USER, "198.51.100.1")), Status.Code.PERMISSION_DENIED,
                    "WORKLOAD_ACCESS_DENIED");
        } finally { close(denied); }
        var ssl = GrpcSslContexts.forClient().trustManager(tls.caCertificate.toFile()).build();
        var noCertificate = NettyChannelBuilder.forAddress("localhost", server.getPort()).sslContext(ssl).build();
        try {
            assertThatThrownBy(() -> stub(noCertificate).assessAuthenticationRisk(request(USER, "198.51.100.1")))
                    .isInstanceOf(StatusRuntimeException.class)
                    .satisfies(error -> assertThat(((StatusRuntimeException)error).getStatus().getCode()).isEqualTo(Status.Code.UNAVAILABLE));
        } finally { close(noCertificate); }
        var client = HttpClient.newHttpClient();
        var health = client.send(HttpRequest.newBuilder(URI.create("http://localhost:" + httpPort + "/actuator/health/readiness")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(health.statusCode()).isEqualTo(200);
        assertThat(health.body()).contains("UP").doesNotContain("jdbc", "postgres");
        for (String path : List.of("/actuator/env", "/actuator/metrics")) {
            var other = client.send(HttpRequest.newBuilder(URI.create("http://localhost:" + httpPort + path)).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertThat(other.statusCode()).as(path).isIn(401, 403);
        }
        assertThat(count()).isZero();
    }
}
