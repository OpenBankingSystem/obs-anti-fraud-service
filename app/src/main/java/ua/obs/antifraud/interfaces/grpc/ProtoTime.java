package ua.obs.antifraud.interfaces.grpc;

import com.google.protobuf.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import ua.obs.antifraud.domain.InvalidValue;

/** Protobuf timestamps limited to the RFC 3339 range; outgoing values use PostgreSQL's microsecond precision. */
public final class ProtoTime {
    private ProtoTime() { }

    public static Instant instant(Timestamp value) {
        if (value.getSeconds() < -62135596800L || value.getSeconds() > 253402300799L
                || value.getNanos() < 0 || value.getNanos() > 999999999) {
            throw new InvalidValue("timestamp");
        }
        return Instant.ofEpochSecond(value.getSeconds(), value.getNanos());
    }

    public static Timestamp timestamp(Instant value) {
        value = value.truncatedTo(ChronoUnit.MICROS);
        return Timestamp.newBuilder().setSeconds(value.getEpochSecond()).setNanos(value.getNano()).build();
    }
}
