package ua.obs.antifraud.infrastructure.persistence;

import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import ua.obs.antifraud.domain.counterparty.CounterpartyFingerprint;
import ua.obs.antifraud.domain.counterparty.IdentifierKind;

/** Column conversions shared by the JDBC adapters. */
final class Rows {
    private Rows() { }

    static OffsetDateTime utc(Instant instant) {
        return instant == null ? null : OffsetDateTime.ofInstant(instant, ZoneOffset.UTC);
    }

    static Instant instant(ResultSet rs, String column) throws SQLException {
        var value = rs.getObject(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }

    static UUID uuid(ResultSet rs, String column) throws SQLException {
        return rs.getObject(column, UUID.class);
    }

    /** Comma-joined for {@code string_to_array}; values are enum-derived and never contain the separator. */
    static <T> String joined(List<T> values, Function<T, String> text) {
        return values.stream().map(text).collect(Collectors.joining(","));
    }

    static List<String> texts(Array array) throws SQLException {
        return List.of((String[])array.getArray());
    }

    static List<UUID> uuids(Array array) throws SQLException {
        return Arrays.asList((UUID[])array.getArray());
    }

    static CounterpartyFingerprint fingerprint(ResultSet rs, IdentifierKind kind, String digestColumn, String hintColumn) throws SQLException {
        byte[] digest = rs.getBytes(digestColumn);
        return digest == null ? null : new CounterpartyFingerprint(kind, digest, rs.getString(hintColumn));
    }
}
