package ua.obs.antifraud.domain;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.assessment.AssessmentRequest;
import ua.obs.antifraud.domain.attempt.AttemptId;
import ua.obs.antifraud.domain.attempt.AuthenticationAttempt;
import ua.obs.antifraud.domain.attempt.ClientApplicationId;
import ua.obs.antifraud.domain.attempt.UntrustedSignals;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.block.Block;
import ua.obs.antifraud.domain.network.IpAddress;
import ua.obs.antifraud.domain.network.IpNetwork;
import ua.obs.antifraud.domain.policy.AssurancePolicy;
import ua.obs.antifraud.domain.policy.RiskContext;
import ua.obs.antifraud.domain.policy.RiskPolicy;
import ua.obs.antifraud.domain.policy.Threshold;
import ua.obs.antifraud.domain.policy.VelocitySnapshot;

public final class DomainFixtures {
    public static final Instant NOW = Instant.parse("2026-10-09T10:00:00.123456Z");
    public static final WorkloadIdentity AUTH = new WorkloadIdentity("spiffe://obs.test/auth");
    private static final AtomicLong SEQUENCE = new AtomicLong();

    private DomainFixtures() { }

    public static UUID uuid7() {
        long sequence = SEQUENCE.incrementAndGet();
        return new UUID((NOW.toEpochMilli() << 16) | 0x7000L | (sequence & 0xfffL), 0x8000000000000000L | sequence);
    }

    /** Production defaults: user 3/10, network 10/50, accounts 5/30. */
    public static RiskPolicy policy(List<IpNetwork> blocked) {
        return new RiskPolicy(Duration.ofMinutes(10), Duration.ofMinutes(5), AssurancePolicy.CUSTOMER_LOGIN_MFA_V1, blocked,
                new Threshold(3, 10), new Threshold(10, 50), new Threshold(5, 30));
    }

    public static AuthenticationAttempt attempt(String ip) {
        return attempt(new UserId(uuid7()), ip, NOW, "test-agent");
    }

    public static AuthenticationAttempt attempt(UserId user, String ip, Instant attemptedAt, String userAgent) {
        return new AuthenticationAttempt(user, new AttemptId(uuid7()), attemptedAt, IpAddress.parse(ip),
                new ClientApplicationId("obs-browser"), new UntrustedSignals("", userAgent));
    }

    public static RiskContext context(AuthenticationAttempt attempt, VelocitySnapshot velocity) {
        return new RiskContext(attempt, NOW, velocity, List.of());
    }

    public static RiskContext context(AuthenticationAttempt attempt, VelocitySnapshot velocity, List<Block> blocks) {
        return new RiskContext(attempt, NOW, velocity, blocks);
    }

    public static AssessmentRequest request(AuthenticationAttempt attempt) {
        return new AssessmentRequest(AUTH, new IdempotencyKey(uuid7().toString()), attempt);
    }
}
