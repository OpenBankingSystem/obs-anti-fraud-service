package ua.obs.antifraud.domain.outcome;

import static org.assertj.core.api.Assertions.*;
import static ua.obs.antifraud.domain.DomainFixtures.*;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.assessment.DecisionId;
import ua.obs.antifraud.domain.assessment.RiskAssessment;
import ua.obs.antifraud.domain.attempt.AttemptId;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.policy.VelocitySnapshot;
import ua.obs.antifraud.domain.protection.ProtectionPolicy;

class AuthenticationOutcomeTest {
    final RiskAssessment decision = RiskAssessment.issue(new DecisionId(uuid7()), request(attempt("198.51.100.1")), NOW, policy(List.of()),
            VelocitySnapshot.including(0, 0, 0), List.of());

    @Test void acceptsOnlyReportsForTheCallersOwnDecisionUserAndAttempt() {
        var report = report(AUTH, decision.user(), decision.attempt(), NOW.plusSeconds(10));
        assertThat(AuthenticationOutcome.record(uuid7(), report, decision, NOW.plusSeconds(11)).report()).isEqualTo(report);
        for (var foreign : List.of(report(new WorkloadIdentity("spiffe://obs.test/other"), decision.user(), decision.attempt(), NOW),
                report(AUTH, new UserId(uuid7()), decision.attempt(), NOW), report(AUTH, decision.user(), new AttemptId(uuid7()), NOW)))
            assertThatThrownBy(() -> AuthenticationOutcome.record(uuid7(), foreign, decision, NOW)).isInstanceOf(OutcomeRejected.UnknownDecision.class);
    }

    @Test void refusesOutcomesThatPrecedeTheirDecisionOrLieInTheFuture() {
        assertThatThrownBy(() -> AuthenticationOutcome.record(uuid7(), report(AUTH, decision.user(), decision.attempt(), NOW.minusSeconds(6)),
                decision, NOW)).isInstanceOf(OutcomeRejected.ImplausibleTime.class);
        assertThatThrownBy(() -> AuthenticationOutcome.record(uuid7(), report(AUTH, decision.user(), decision.attempt(), NOW.plusSeconds(6)),
                decision, NOW)).isInstanceOf(OutcomeRejected.ImplausibleTime.class);
        // Outbox delivery may be late: an outcome hours after its decision is still accepted.
        assertThat(AuthenticationOutcome.record(uuid7(), report(AUTH, decision.user(), decision.attempt(), NOW.plusSeconds(1)), decision,
                NOW.plus(Duration.ofHours(6)))).isNotNull();
    }

    @Test void replaysOnlyTheIdenticalReport() {
        var report = report(AUTH, decision.user(), decision.attempt(), NOW);
        var outcome = AuthenticationOutcome.record(uuid7(), report, decision, NOW);
        assertThat(outcome.replay(report.fingerprint())).isSameAs(outcome);
        var other = new OutcomeReport(AUTH, report.idempotencyKey(), report.decision(), report.user(), report.attempt(),
                AuthenticationOutcomeType.SECOND_FACTOR_VERIFIED, NOW);
        assertThatThrownBy(() -> outcome.replay(other.fingerprint())).isInstanceOf(OutcomeRejected.IdempotencyConflict.class);
    }

    @Test void suspectsCompromiseAtTheConfiguredNumberOfFailedAttempts() {
        var protection = new ProtectionPolicy(Duration.ofHours(24), 3, Duration.ofHours(24), Duration.ofDays(7), Duration.ofDays(90));
        assertThat(protection.suspectsCompromise(2)).isFalse();
        assertThat(protection.suspectsCompromise(3)).isTrue();
        assertThat(protection.failureWindowStart(NOW)).isEqualTo(NOW.minus(Duration.ofHours(24)));
        assertThatThrownBy(() -> new ProtectionPolicy(Duration.ofHours(24), 1, Duration.ofHours(24), Duration.ofDays(7), Duration.ofDays(90)))
                .isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new ProtectionPolicy(Duration.ofHours(24), 3, Duration.ofDays(91), Duration.ofDays(7), Duration.ofDays(90)))
                .isInstanceOf(InvalidValue.class);
        assertThat(AuthenticationOutcomeType.SECOND_FACTOR_VERIFIED.isFailure()).isFalse();
        assertThat(AuthenticationOutcomeType.SECOND_FACTOR_EXHAUSTED.isFailure()).isTrue();
    }

    private OutcomeReport report(WorkloadIdentity caller, UserId user, AttemptId attempt, Instant at) {
        return new OutcomeReport(caller, new IdempotencyKey(uuid7().toString()), decision.id(), user, attempt,
                AuthenticationOutcomeType.SECOND_FACTOR_REJECTED, at);
    }
}
