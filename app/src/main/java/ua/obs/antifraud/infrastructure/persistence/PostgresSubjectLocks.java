package ua.obs.antifraud.infrastructure.persistence;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collection;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import ua.obs.antifraud.application.SubjectLocks;

/** Transaction-scoped PostgreSQL advisory locks, keyed by the first 64 bits of each subject's SHA-256. */
@Component
class PostgresSubjectLocks implements SubjectLocks {
    private final JdbcClient jdbc;

    PostgresSubjectLocks(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override public void acquire(Collection<String> subjects) {
        // Ascending key order is the global lock order; a hash collision only adds serialization.
        subjects.stream().map(PostgresSubjectLocks::key).distinct().sorted().forEach(key ->
                jdbc.sql("SELECT 1 FROM pg_advisory_xact_lock(:key)").param("key", key).query(Integer.class).single());
    }

    private static long key(String subject) {
        try {
            return ByteBuffer.wrap(MessageDigest.getInstance("SHA-256").digest(subject.getBytes(StandardCharsets.UTF_8))).getLong();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }
}
