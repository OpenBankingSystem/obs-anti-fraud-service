package ua.obs.antifraud.domain.outcome;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.RequestFingerprint;
import ua.obs.antifraud.domain.Uuid7;
import ua.obs.antifraud.domain.assessment.RiskAssessment;

/**
 * Aggregate root: an immutable record of what followed a risk decision. Outcomes close the loop: a correct
 * password followed by failing second factors is the strongest sign that a password is in the wrong hands.
 */
public final class AuthenticationOutcome {
    static final Duration CLOCK_SKEW = Duration.ofSeconds(5);

    private final UUID id;
    private final OutcomeReport report;
    private final RequestFingerprint fingerprint;
    private final Instant receivedAt;

    private AuthenticationOutcome(UUID id, OutcomeReport report, RequestFingerprint fingerprint, Instant receivedAt) {
        if (report == null || fingerprint == null || receivedAt == null) throw new InvalidValue("authentication outcome");
        this.id = Uuid7.require(id, "outcome");
        this.report = report;
        this.fingerprint = fingerprint;
        this.receivedAt = receivedAt;
    }

    /** Accepts a report only for a decision issued to the same caller, user and attempt, at a plausible time. */
    public static AuthenticationOutcome record(UUID id, OutcomeReport report, RiskAssessment decision, Instant now) {
        if (decision == null || !decision.caller().equals(report.caller()) || !decision.user().equals(report.user())
                || !decision.attempt().equals(report.attempt())) {
            throw new OutcomeRejected.UnknownDecision();
        }
        if (report.occurredAt().isBefore(decision.receivedAt().minus(CLOCK_SKEW)) || report.occurredAt().isAfter(now.plus(CLOCK_SKEW))) {
            throw new OutcomeRejected.ImplausibleTime();
        }
        return new AuthenticationOutcome(id, report, report.fingerprint(), now);
    }

    public static AuthenticationOutcome restore(UUID id, OutcomeReport report, RequestFingerprint fingerprint, Instant receivedAt) {
        return new AuthenticationOutcome(id, report, fingerprint, receivedAt);
    }

    public AuthenticationOutcome replay(RequestFingerprint retried) {
        if (!fingerprint.equals(retried)) throw new OutcomeRejected.IdempotencyConflict();
        return this;
    }

    public UUID id() { return id; }
    public OutcomeReport report() { return report; }
    public RequestFingerprint fingerprint() { return fingerprint; }
    public Instant receivedAt() { return receivedAt; }
}
