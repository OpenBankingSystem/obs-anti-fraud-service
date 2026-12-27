package ua.obs.antifraud.infrastructure.persistence;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.annotation.Id;
import org.springframework.data.jdbc.repository.query.Modifying;
import org.springframework.data.jdbc.repository.query.Query;
import org.springframework.data.relational.core.mapping.Table;
import org.springframework.data.repository.Repository;
import org.springframework.data.repository.query.Param;

/** Spring Data JDBC repository of {@code anti_fraud.authentication_outcomes}; inserts go through JdbcAggregateOperations. */
interface OutcomeRows extends Repository<OutcomeRows.Row, UUID> {
    @Table(schema = "anti_fraud", value = "authentication_outcomes")
    record Row(@Id UUID outcomeId, String caller, String idempotencyKey, byte[] payloadHash, UUID decisionId, UUID userId,
            UUID authenticationAttemptId, String outcome, Instant occurredAt, Instant receivedAt, UUID protectionBlockId) { }

    Optional<Row> findById(UUID outcomeId);

    Optional<Row> findByCallerAndIdempotencyKey(String caller, String idempotencyKey);

    @Modifying
    @Query("UPDATE anti_fraud.authentication_outcomes SET protection_block_id = :block WHERE outcome_id = :id")
    void recordProtection(@Param("id") UUID outcomeId, @Param("block") UUID block);

    @Query("""
            SELECT count(DISTINCT authentication_attempt_id) FROM anti_fraud.authentication_outcomes
             WHERE user_id = :user AND outcome <> 'SECOND_FACTOR_VERIFIED' AND occurred_at > :since
               AND occurred_at > COALESCE((SELECT max(occurred_at) FROM anti_fraud.authentication_outcomes
                                            WHERE user_id = :user AND outcome = 'SECOND_FACTOR_VERIFIED'), '-infinity')
            """)
    int failedAttemptsSinceLastSuccess(@Param("user") UUID user, @Param("since") Instant since);
}
