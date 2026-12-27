package ua.obs.antifraud.domain.assessment;

import static org.assertj.core.api.Assertions.*;
import static ua.obs.antifraud.domain.DomainFixtures.*;

import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.attempt.AuthenticationAttempt;
import ua.obs.antifraud.domain.attempt.UntrustedSignals;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.network.IpAddress;
import ua.obs.antifraud.domain.policy.RiskDecision;
import ua.obs.antifraud.domain.policy.RiskPolicy;
import ua.obs.antifraud.domain.policy.VelocitySnapshot;

class RiskAssessmentTest {
    final RiskPolicy policy = policy(List.of());

    @Test void issuesAnAttemptBoundDecisionUnderTheCurrentPolicyRevision() {
        var request = request(attempt("198.51.100.1"));
        var assessment = issue(request, VelocitySnapshot.including(2, 0, 0));
        assertThat(assessment.user()).isEqualTo(request.attempt().user());
        assertThat(assessment.attempt()).isEqualTo(request.attempt().id());
        assertThat(assessment.receivedAt()).isEqualTo(NOW);
        assertThat(assessment.validUntil()).isEqualTo(NOW.plus(Duration.ofMinutes(5)));
        assertThat(assessment.verdict().decision()).isEqualTo(RiskDecision.STEP_UP);
        assertThat(assessment.policyRevision()).isEqualTo(policy.revision());
        assertThat(assessment.fingerprint()).isEqualTo(request.fingerprint());
    }

    @Test void replaysOnlyIdenticalRequestsAndNeverRefreshesAnExpiredDecision() {
        var request = request(attempt("198.51.100.1"));
        var assessment = issue(request, VelocitySnapshot.including(0, 0, 0));
        assertThat(assessment.replay(request.fingerprint(), assessment.validUntil().minusNanos(1000))).isSameAs(assessment);
        var altered = new AssessmentRequest(request.caller(), request.idempotencyKey(), attempt(request.attempt().user(), "198.51.100.1",
                request.attempt().attemptedAt(), "another-agent"));
        assertThatThrownBy(() -> assessment.replay(altered.fingerprint(), NOW)).isInstanceOf(AssessmentRejected.IdempotencyConflict.class);
        assertThatThrownBy(() -> assessment.replay(request.fingerprint(), assessment.validUntil()))
                .isInstanceOf(AssessmentRejected.DecisionExpired.class);
    }

    @Test void acceptsOnlyAttemptsInsideTheFreshnessWindow() {
        var user = new UserId(uuid7());
        for (var attemptedAt : List.of(NOW.minusSeconds(30), NOW, NOW.plusSeconds(5)))
            assertThat(issue(request(attempt(user, "198.51.100.1", attemptedAt, "agent")), VelocitySnapshot.including(0, 0, 0))).isNotNull();
        for (var attemptedAt : List.of(NOW.minusSeconds(30).minusNanos(1000), NOW.plusSeconds(5).plusNanos(1000)))
            assertThatThrownBy(() -> issue(request(attempt(user, "198.51.100.1", attemptedAt, "agent")), VelocitySnapshot.including(0, 0, 0)))
                    .isInstanceOf(AssessmentRejected.StaleAttempt.class);
    }

    @Test void fingerprintCoversUntrustedSignalsButNotAddressSpelling() {
        AuthenticationAttempt original = attempt(new UserId(uuid7()), "2001:db8::1", NOW, "agent");
        var key = new IdempotencyKey("key-1");
        var same = new AuthenticationAttempt(original.user(), original.id(), original.attemptedAt(),
                IpAddress.parse("2001:0DB8:0:0:0:0:0:1"), original.application(), original.signals());
        assertThat(new AssessmentRequest(AUTH, key, same).fingerprint()).isEqualTo(new AssessmentRequest(AUTH, key, original).fingerprint());
        var otherAgent = new AuthenticationAttempt(original.user(), original.id(), original.attemptedAt(), original.clientAddress(),
                original.application(), new UntrustedSignals("", "agent2"));
        assertThat(new AssessmentRequest(AUTH, key, otherAgent).fingerprint()).isNotEqualTo(new AssessmentRequest(AUTH, key, original).fingerprint());
        assertThat(new AssessmentRequest(AUTH, new IdempotencyKey("key-2"), original).fingerprint())
                .isNotEqualTo(new AssessmentRequest(AUTH, key, original).fingerprint());
    }

    private RiskAssessment issue(AssessmentRequest request, VelocitySnapshot velocity) {
        return RiskAssessment.issue(new DecisionId(uuid7()), request, NOW, policy, velocity, List.of());
    }
}
