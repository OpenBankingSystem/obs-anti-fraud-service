package ua.obs.antifraud;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.google.rpc.ErrorInfo;
import io.grpc.ManagedChannel;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.NettyChannelBuilder;
import io.grpc.protobuf.StatusProto;
import io.micrometer.core.instrument.MeterRegistry;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.grpc.server.lifecycle.GrpcServerLifecycle;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.testcontainers.postgresql.PostgreSQLContainer;
import ua.obs.antifraud.api.v1.AssessAuthenticationRiskRequest;
import ua.obs.antifraud.api.v1.AssessAuthenticationRiskResponse;
import ua.obs.antifraud.api.v1.AuthenticationRiskDecision;
import ua.obs.antifraud.api.v1.AuthenticationRiskServiceGrpc;
import ua.obs.antifraud.api.v1.RiskControlServiceGrpc;
import ua.obs.antifraud.infrastructure.id.UuidV7Generator;
import ua.obs.antifraud.interfaces.grpc.ProtoTime;

/**
 * One PostgreSQL 18 container, real mTLS and one Spring context shared by every integration test class.
 * Enforced policy: user attempts 3/6, network attempts 4/8, distinct network accounts 3/5 (step-up/deny), so
 * each rule can be driven on its own. Shadow candidates: user attempts 2/4 and blocklist 192.0.2.0/24.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
abstract class IntegrationTestSupport {
    static final String USER = "01900000-0000-7000-8000-000000000001";
    static final String AUTH = "spiffe://obs.test/auth";
    static final String OPERATOR = "spiffe://obs.test/operator";
    static final String PAYMENT = "spiffe://obs.test/payment-service";
    /** Test-only fingerprint key: 32 bytes of 0x2a. */
    static final String IDENTIFIER_KEY = Base64.getEncoder().encodeToString("*".repeat(32).getBytes(StandardCharsets.US_ASCII));
    static final AuthenticationRiskDecision ALLOW = AuthenticationRiskDecision.AUTHENTICATION_RISK_DECISION_ALLOW;
    static final AuthenticationRiskDecision STEP_UP = AuthenticationRiskDecision.AUTHENTICATION_RISK_DECISION_STEP_UP;
    static final AuthenticationRiskDecision DENY = AuthenticationRiskDecision.AUTHENTICATION_RISK_DECISION_DENY;
    static final PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:18-alpine");
    static final TlsTestMaterial tls;
    static {
        try {
            tls = new TlsTestMaterial();
            postgres.start();
            Runtime.getRuntime().addShutdownHook(new Thread(tls::delete));
        } catch (Exception ex) {
            throw new ExceptionInInitializerError(ex);
        }
    }

    @DynamicPropertySource static void properties(DynamicPropertyRegistry p) {
        p.add("spring.datasource.url", postgres::getJdbcUrl);
        p.add("spring.datasource.username", postgres::getUsername);
        p.add("spring.datasource.password", postgres::getPassword);
        p.add("spring.grpc.server.port", () -> 0);
        p.add("spring.ssl.bundle.pem.fraud-server.keystore.certificate", () -> tls.authorized.certificate().toString());
        p.add("spring.ssl.bundle.pem.fraud-server.keystore.private-key", () -> tls.authorized.key().toString());
        p.add("spring.ssl.bundle.pem.fraud-server.truststore.certificate", () -> tls.caCertificate.toString());
        p.add("fraud.access.risk-callers", () -> AUTH);
        p.add("fraud.access.operators", () -> OPERATOR);
        p.add("fraud.access.event-sources", () -> AUTH);
        p.add("fraud.access.payment-callers", () -> PAYMENT);
        p.add("fraud.identifiers.key", () -> IDENTIFIER_KEY);
        p.add("fraud.policy.blocked-networks", () -> "203.0.113.0/24,2001:db8:bad::/48");
        p.add("fraud.policy.user-attempts.step-up", () -> 3);
        p.add("fraud.policy.user-attempts.deny", () -> 6);
        p.add("fraud.policy.user-attempts.shadow-step-up", () -> 2);
        p.add("fraud.policy.user-attempts.shadow-deny", () -> 4);
        p.add("fraud.policy.network-attempts.step-up", () -> 4);
        p.add("fraud.policy.network-attempts.deny", () -> 8);
        p.add("fraud.policy.network-accounts.step-up", () -> 3);
        p.add("fraud.policy.network-accounts.deny", () -> 5);
        p.add("fraud.policy.shadow-blocked-networks", () -> "192.0.2.0/24");
    }

    @Autowired GrpcServerLifecycle server;
    @Autowired JdbcTemplate jdbc;
    @Autowired UuidV7Generator ids;
    @Autowired MeterRegistry meters;
    @MockitoBean Clock clock;
    @LocalServerPort int httpPort;
    final AtomicReference<Instant> now = new AtomicReference<>();
    ManagedChannel authChannel;
    ManagedChannel operatorChannel;
    ManagedChannel paymentChannel;

    @BeforeEach void prepare() throws Exception {
        now.set(Instant.now().truncatedTo(ChronoUnit.MICROS));
        when(clock.instant()).thenAnswer(i -> now.get());
        when(clock.millis()).thenAnswer(i -> now.get().toEpochMilli());
        jdbc.execute("""
                TRUNCATE anti_fraud.authentication_outcomes, anti_fraud.security_events, anti_fraud.payment_assessments,
                         anti_fraud.assessment_labels, anti_fraud.authentication_assessments, anti_fraud.risk_blocks, anti_fraud.audit_outbox
                """);
        authChannel = channel(tls.auth);
        operatorChannel = channel(tls.operator);
        paymentChannel = channel(tls.resource);
    }

    @AfterEach void closeChannels() throws Exception {
        close(authChannel);
        close(operatorChannel);
        close(paymentChannel);
    }

    String newUser() { return ids.nextId().toString(); }

    AssessAuthenticationRiskRequest request(String user, String ip) {
        return AssessAuthenticationRiskRequest.newBuilder().setIdempotencyKey(ids.nextId().toString()).setUserId(user)
                .setAuthenticationAttemptId(ids.nextId().toString()).setAttemptedAt(ProtoTime.timestamp(now.get()))
                .setClientIp(ip).setClientApplicationId("obs-browser").setUserAgent("integration-test-agent")
                .setDeviceReference("device-42").build();
    }

    AssessAuthenticationRiskResponse assess(AssessAuthenticationRiskRequest request) {
        return stub(authChannel).assessAuthenticationRisk(request);
    }

    AuthenticationRiskServiceGrpc.AuthenticationRiskServiceBlockingStub stub(ManagedChannel channel) {
        return AuthenticationRiskServiceGrpc.newBlockingStub(channel).withDeadlineAfter(5, TimeUnit.SECONDS);
    }

    RiskControlServiceGrpc.RiskControlServiceBlockingStub control(ManagedChannel channel) {
        return RiskControlServiceGrpc.newBlockingStub(channel).withDeadlineAfter(5, TimeUnit.SECONDS);
    }

    int count() { return jdbc.queryForObject("SELECT count(*) FROM anti_fraud.authentication_assessments", Integer.class); }

    /** A text column (or {@code array_to_string(...)} expression) of the assessment row behind a response. */
    String column(AssessAuthenticationRiskResponse response, String expression) {
        return jdbc.queryForObject("SELECT " + expression + " FROM anti_fraud.authentication_assessments WHERE decision_id = ?::uuid",
                String.class, response.getDecisionId());
    }

    String signals(AssessAuthenticationRiskResponse response) { return column(response, "array_to_string(signals, ',')"); }

    ManagedChannel channel(TlsTestMaterial.Leaf leaf) throws Exception {
        var ssl = GrpcSslContexts.forClient().trustManager(tls.caCertificate.toFile())
                .keyManager(leaf.certificate().toFile(), leaf.key().toFile()).build();
        return NettyChannelBuilder.forAddress("localhost", server.getPort()).sslContext(ssl).build();
    }

    static void close(ManagedChannel channel) throws Exception {
        if (channel != null) channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
    }

    static void failure(Runnable operation, Status.Code expected, String reason) {
        assertThatThrownBy(operation::run).isInstanceOf(StatusRuntimeException.class).satisfies(error -> {
            var status = StatusProto.fromThrowable(error);
            assertThat(status).isNotNull();
            assertThat(Status.fromCodeValue(status.getCode()).getCode()).isEqualTo(expected);
            assertThat(status.getDetails(0).unpack(ErrorInfo.class).getReason()).isEqualTo(reason);
        });
    }
}
