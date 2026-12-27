package ua.obs.antifraud.infrastructure.persistence;

import static ua.obs.antifraud.infrastructure.persistence.Rows.instant;
import static ua.obs.antifraud.infrastructure.persistence.Rows.utc;
import static ua.obs.antifraud.infrastructure.persistence.Rows.uuid;

import java.sql.Types;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import ua.obs.antifraud.domain.RequestFingerprint;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.block.BlockId;
import ua.obs.antifraud.domain.counterparty.IdentifierKind;
import ua.obs.antifraud.domain.security.SecurityEvent;
import ua.obs.antifraud.domain.security.SecurityEventRepository;
import ua.obs.antifraud.domain.security.SecurityEventType;

@Repository
class JdbcSecurityEventRepository implements SecurityEventRepository {
    private final JdbcClient jdbc;

    JdbcSecurityEventRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override public Optional<SecurityEvent> find(WorkloadIdentity source, UUID eventId) {
        return jdbc.sql("""
                SELECT user_id, event_type, occurred_at, received_at, payload_hash, new_phone_fingerprint, new_phone_hint
                  FROM anti_fraud.security_events WHERE source = :source AND event_id = :id
                """).param("source", source.uri()).param("id", eventId)
                .query((rs, row) -> SecurityEvent.restore(source, eventId, new UserId(uuid(rs, "user_id")),
                        SecurityEventType.valueOf(rs.getString("event_type")), instant(rs, "occurred_at"), instant(rs, "received_at"),
                        new RequestFingerprint(rs.getBytes("payload_hash")),
                        Rows.fingerprint(rs, IdentifierKind.PHONE, "new_phone_fingerprint", "new_phone_hint")))
                .optional();
    }

    @Override public void add(SecurityEvent event) {
        var phone = event.newPhone();
        jdbc.sql("""
                INSERT INTO anti_fraud.security_events
                    (source, event_id, payload_hash, user_id, event_type, sensitive, occurred_at, received_at, new_phone_fingerprint, new_phone_hint)
                VALUES (:source, :id, :payload, :user, :type, :sensitive, :occurred, :received, :phone, :hint)
                """).param("source", event.source().uri()).param("id", event.eventId()).param("payload", event.fingerprint().digest())
                .param("user", event.user().value()).param("type", event.type().name()).param("sensitive", event.type().sensitive())
                .param("occurred", utc(event.occurredAt())).param("received", utc(event.receivedAt()))
                .param("phone", phone.map(fingerprint -> fingerprint.digest()).orElse(null), Types.BINARY)
                .param("hint", phone.map(fingerprint -> fingerprint.hint()).orElse(null), Types.VARCHAR)
                .update();
    }

    @Override public void recordProtection(WorkloadIdentity source, UUID eventId, BlockId block) {
        jdbc.sql("UPDATE anti_fraud.security_events SET protection_block_id = :block WHERE source = :source AND event_id = :id")
                .param("block", block.value()).param("source", source.uri()).param("id", eventId).update();
    }

    @Override public Optional<BlockId> protectionBlock(WorkloadIdentity source, UUID eventId) {
        return jdbc.sql("SELECT protection_block_id FROM anti_fraud.security_events WHERE source = :source AND event_id = :id")
                .param("source", source.uri()).param("id", eventId)
                .query((rs, row) -> Optional.ofNullable(uuid(rs, "protection_block_id")).map(BlockId::new)).optional().flatMap(found -> found);
    }

    @Override public boolean sensitiveChangeReceivedAfter(UserId user, Instant since, Instant assessedAt) {
        return jdbc.sql("""
                SELECT EXISTS (SELECT 1 FROM anti_fraud.security_events
                                WHERE user_id = :user AND sensitive AND occurred_at > :since AND received_at > :assessed)
                """).param("user", user.value()).param("since", utc(since)).param("assessed", utc(assessedAt))
                .query(Boolean.class).single();
    }

    @Override public Optional<Instant> latestSensitiveChange(UserId user, Instant since) {
        return jdbc.sql("SELECT max(occurred_at) AS latest FROM anti_fraud.security_events WHERE user_id = :user AND sensitive AND occurred_at > :since")
                .param("user", user.value()).param("since", utc(since)).query((rs, row) -> Optional.ofNullable(instant(rs, "latest")))
                .single();
    }
}
