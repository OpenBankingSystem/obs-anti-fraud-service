package ua.obs.antifraud.infrastructure.persistence;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jdbc.core.JdbcAggregateOperations;
import org.springframework.stereotype.Repository;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.RequestFingerprint;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.assessment.DecisionId;
import ua.obs.antifraud.domain.attempt.AttemptId;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.block.BlockId;
import ua.obs.antifraud.domain.outcome.AuthenticationOutcome;
import ua.obs.antifraud.domain.outcome.AuthenticationOutcomeRepository;
import ua.obs.antifraud.domain.outcome.AuthenticationOutcomeType;
import ua.obs.antifraud.domain.outcome.OutcomeReport;

/** Spring Data JDBC adapter. Outcome IDs are assigned by the domain, so new rows are inserted explicitly. */
@Repository
class JdbcAuthenticationOutcomeRepository implements AuthenticationOutcomeRepository {
    private final OutcomeRows rows;
    private final JdbcAggregateOperations aggregates;

    JdbcAuthenticationOutcomeRepository(OutcomeRows rows, JdbcAggregateOperations aggregates) {
        this.rows = rows;
        this.aggregates = aggregates;
    }

    @Override public Optional<AuthenticationOutcome> findByIdempotencyKey(WorkloadIdentity caller, IdempotencyKey key) {
        return rows.findByCallerAndIdempotencyKey(caller.uri(), key.value()).map(row -> AuthenticationOutcome.restore(row.outcomeId(),
                new OutcomeReport(caller, key, new DecisionId(row.decisionId()), new UserId(row.userId()),
                        new AttemptId(row.authenticationAttemptId()), AuthenticationOutcomeType.valueOf(row.outcome()), row.occurredAt()),
                new RequestFingerprint(row.payloadHash()), row.receivedAt()));
    }

    @Override public void add(AuthenticationOutcome outcome) {
        var report = outcome.report();
        aggregates.insert(new OutcomeRows.Row(outcome.id(), report.caller().uri(), report.idempotencyKey().value(), outcome.fingerprint().digest(),
                report.decision().value(), report.user().value(), report.attempt().value(), report.type().name(), report.occurredAt(),
                outcome.receivedAt(), null));
    }

    @Override public void recordProtection(UUID outcomeId, BlockId block) {
        rows.recordProtection(outcomeId, block.value());
    }

    @Override public Optional<BlockId> protectionBlock(UUID outcomeId) {
        return rows.findById(outcomeId).map(OutcomeRows.Row::protectionBlockId).map(BlockId::new);
    }

    @Override public int failedAttemptsSinceLastSuccess(UserId user, Instant since) {
        return rows.failedAttemptsSinceLastSuccess(user.value(), since);
    }

}
