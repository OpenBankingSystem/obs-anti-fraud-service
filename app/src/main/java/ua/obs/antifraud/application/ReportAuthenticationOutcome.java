package ua.obs.antifraud.application;

import ua.obs.antifraud.audit.AuditContext;
import ua.obs.antifraud.audit.FraudAudit;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionOperations;
import ua.obs.antifraud.domain.IdentifierGenerator;
import ua.obs.antifraud.domain.assessment.RiskAssessmentRepository;
import ua.obs.antifraud.domain.block.AutomaticTrigger;
import ua.obs.antifraud.domain.block.Block;
import ua.obs.antifraud.domain.block.BlockEffect;
import ua.obs.antifraud.domain.block.BlockId;
import ua.obs.antifraud.domain.block.BlockSubject;
import ua.obs.antifraud.domain.outcome.AuthenticationOutcome;
import ua.obs.antifraud.domain.outcome.AuthenticationOutcomeRepository;
import ua.obs.antifraud.domain.outcome.OutcomeRejected;
import ua.obs.antifraud.domain.outcome.OutcomeReport;
import ua.obs.antifraud.domain.protection.ProtectionPolicy;

/**
 * Use case: record what followed a risk decision. When a customer's password keeps working but their second
 * factor keeps failing, the account is protected with an automatic block until an operator has checked it.
 */
@Service
public class ReportAuthenticationOutcome {
    public record Receipt(AuthenticationOutcome outcome, Optional<BlockId> protectionBlock) { }

    private final AuthenticationOutcomeRepository outcomes;
    private final RiskAssessmentRepository assessments;
    private final AutomaticProtection protection;
    private final ProtectionPolicy policy;
    private final SubjectLocks locks;
    private final IdentifierGenerator ids;
    private final TransactionOperations transactions;
    private final ActivityTelemetry telemetry;
    private final Clock clock;
    private final FraudAudit audit;

    public ReportAuthenticationOutcome(AuthenticationOutcomeRepository outcomes, RiskAssessmentRepository assessments,
            AutomaticProtection protection, ProtectionPolicy policy, SubjectLocks locks, IdentifierGenerator ids,
            TransactionOperations transactions, ActivityTelemetry telemetry, Clock clock, FraudAudit audit) {
        this.outcomes = outcomes;
        this.assessments = assessments;
        this.protection = protection;
        this.policy = policy;
        this.locks = locks;
        this.ids = ids;
        this.transactions = transactions;
        this.telemetry = telemetry;
        this.clock = clock;
        this.audit = audit;
    }

    public Receipt report(OutcomeReport report) {
        var fingerprint = report.fingerprint();
        var result = Objects.requireNonNull(transactions.execute(status -> {
            // The user lock is the one assessments take, so protection and the next login cannot interleave.
            locks.acquire(List.of("outcome-key:" + report.caller().uri() + ":" + report.idempotencyKey().value(), "user:" + report.user()));
            Instant now = clock.instant().truncatedTo(ChronoUnit.MICROS);
            var previous = outcomes.findByIdempotencyKey(report.caller(), report.idempotencyKey());
            if (previous.isPresent()) {
                var replayed = previous.get().replay(fingerprint);
                return new Result(new Receipt(replayed, outcomes.protectionBlock(replayed.id())), false, Optional.empty());
            }
            var decision = assessments.findById(report.decision()).orElseThrow(OutcomeRejected.UnknownDecision::new);
            var outcome = AuthenticationOutcome.record(ids.next(), report, decision, now);
            outcomes.add(outcome);
            audit.success(AuditContext.workload(report.caller().uri()), "AUTHENTICATION_" + report.type().name() + "_REPORTED", "CREATE", "AUTHENTICATION_OUTCOME", outcome.id());
            Optional<Block> placed = Optional.empty();
            if (report.type().isFailure()
                    && policy.suspectsCompromise(outcomes.failedAttemptsSinceLastSuccess(report.user(), policy.failureWindowStart(now)))) {
                placed = protection.protect(AutomaticTrigger.SECOND_FACTOR_FAILURES, new BlockSubject.User(report.user()), BlockEffect.DENY,
                        policy.compromiseBlock(), outcome.id().toString(), now);
                placed.ifPresent(block -> outcomes.recordProtection(outcome.id(), block.id()));
            }
            return new Result(new Receipt(outcome, placed.map(Block::id)), true, placed);
        }));
        if (result.recorded()) {
            telemetry.outcomeRecorded(report.type());
            result.placed().ifPresent(telemetry::protectionTriggered);
        }
        return result.receipt();
    }

    private record Result(Receipt receipt, boolean recorded, Optional<Block> placed) { }
}
