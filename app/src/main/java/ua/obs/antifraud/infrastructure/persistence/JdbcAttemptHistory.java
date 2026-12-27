package ua.obs.antifraud.infrastructure.persistence;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import ua.obs.antifraud.domain.policy.AttemptHistory;
import ua.obs.antifraud.domain.policy.VelocityQuery;
import ua.obs.antifraud.domain.policy.VelocitySnapshot;

/** Velocity read straight from the assessment log, using index-ordered scans that stop at the ceilings. */
@Repository
class JdbcAttemptHistory implements AttemptHistory {
    private final JdbcClient jdbc;

    JdbcAttemptHistory(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override public VelocitySnapshot recent(VelocityQuery query) {
        var since = OffsetDateTime.ofInstant(query.since(), ZoneOffset.UTC);
        int userAttempts = jdbc.sql("""
                SELECT count(*) FROM (
                    SELECT 1 FROM anti_fraud.authentication_assessments
                     WHERE user_id = :user AND received_at > :since
                     ORDER BY received_at DESC LIMIT :ceiling) recent
                """).param("user", query.user().value()).param("since", since).param("ceiling", query.userCeiling())
                .query(Integer.class).single();
        // Fan-out is measured over the same capped scan: beyond the ceiling the network is denied anyway.
        var network = jdbc.sql("""
                SELECT count(*), count(DISTINCT user_id) FILTER (WHERE user_id <> :user) FROM (
                    SELECT user_id FROM anti_fraud.authentication_assessments
                     WHERE client_network = CAST(:network AS cidr) AND received_at > :since
                     ORDER BY received_at DESC LIMIT :ceiling) recent
                """).param("user", query.user().value()).param("network", query.network().toString()).param("since", since)
                .param("ceiling", query.networkCeiling())
                .query((rs, row) -> new int[] {rs.getInt(1), rs.getInt(2)}).single();
        return VelocitySnapshot.including(userAttempts, network[0], network[1]);
    }
}
