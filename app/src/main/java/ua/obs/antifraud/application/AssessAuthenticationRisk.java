package ua.obs.antifraud.application;

import ua.obs.antifraud.audit.AuditContext;
import ua.obs.antifraud.audit.FraudAudit;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionOperations;
import ua.obs.antifraud.domain.IdentifierGenerator;
import ua.obs.antifraud.domain.RequestFingerprint;
import ua.obs.antifraud.domain.assessment.AssessmentRejected;
import ua.obs.antifraud.domain.assessment.AssessmentRequest;
import ua.obs.antifraud.domain.assessment.DecisionId;
import ua.obs.antifraud.domain.assessment.RiskAssessment;
import ua.obs.antifraud.domain.assessment.RiskAssessmentRepository;
import ua.obs.antifraud.domain.block.BlockLookup;
import ua.obs.antifraud.domain.block.BlockRepository;
import ua.obs.antifraud.domain.policy.AttemptHistory;
import ua.obs.antifraud.domain.policy.RiskPolicy;

/**
 * Use case: decide, once, how risky an authentication attempt is. Identical retries replay the original
 * decision without being counted again; every new decision becomes history for later velocity.
 */
@Service
public class AssessAuthenticationRisk {
    private final RiskAssessmentRepository assessments;
    private final AttemptHistory history;
    private final BlockRepository blocks;
    private final RiskPolicy policy;
    private final SubjectLocks locks;
    private final IdentifierGenerator ids;
    private final TransactionOperations transactions;
    private final AssessmentTelemetry telemetry;
    private final Clock clock;
    private final FraudAudit audit;

    public AssessAuthenticationRisk(RiskAssessmentRepository assessments, AttemptHistory history, BlockRepository blocks,
            RiskPolicy policy, SubjectLocks locks, IdentifierGenerator ids, TransactionOperations transactions, AssessmentTelemetry telemetry, Clock clock, FraudAudit audit) {
        this.assessments = assessments;
        this.history = history;
        this.blocks = blocks;
        this.policy = policy;
        this.locks = locks;
        this.ids = ids;
        this.transactions = transactions;
        this.telemetry = telemetry;
        this.clock = clock;
        this.audit = audit;
    }

    public RiskAssessment assess(AssessmentRequest request) {
        var fingerprint = request.fingerprint();
        Outcome outcome;
        try {
            outcome = Objects.requireNonNull(transactions.execute(status -> decide(request, fingerprint)));
        } catch (AssessmentRejected rejection) {
            telemetry.rejected(rejection);
            throw rejection;
        }
        if (outcome.issued()) telemetry.issued(outcome.assessment());
        return outcome.assessment();
    }

    private Outcome decide(AssessmentRequest request, RequestFingerprint fingerprint) {
        var caller = request.caller().uri();
        var attempt = request.attempt();
        locks.acquire(List.of("key:" + caller + ":" + request.idempotencyKey().value(), "attempt:" + caller + ":" + attempt.id(),
                "user:" + attempt.user(), "network:" + attempt.network()));
        // Read the clock after the locks: a request that waited must not be judged at its arrival time.
        Instant now = clock.instant().truncatedTo(ChronoUnit.MICROS);
        var previous = assessments.findByIdempotencyKey(request.caller(), request.idempotencyKey());
        if (previous.isPresent()) return new Outcome(previous.get().replay(fingerprint, now), false);
        if (assessments.existsForAttempt(request.caller(), attempt.id())) throw new AssessmentRejected.AttemptAlreadyAssessed();
        var velocity = history.recent(policy.velocityQuery(attempt, now));
        // A block committed after this read applies from the next attempt on.
        var active = blocks.activeFor(BlockLookup.forAttempt(attempt.user(), attempt.clientAddress()), now);
        var assessment = RiskAssessment.issue(new DecisionId(ids.next()), request, now, policy, velocity, active);
        assessments.add(assessment);
        boolean denied = assessment.verdict().decision() == ua.obs.antifraud.domain.policy.RiskDecision.DENY;
        audit.outcome(AuditContext.workload(request.caller().uri()), denied ? "AUTHENTICATION_RISK_DENIED" : "AUTHENTICATION_RISK_ASSESSED", "CREATE", "AUTHENTICATION_RISK_ASSESSMENT", assessment.id().value(), denied ? "DENIED" : "SUCCESS", denied ? assessment.verdict().reason().name() : null);
        return new Outcome(assessment, true);
    }

    private record Outcome(RiskAssessment assessment, boolean issued) { }
}
