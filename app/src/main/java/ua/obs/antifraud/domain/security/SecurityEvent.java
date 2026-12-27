package ua.obs.antifraud.domain.security;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.RequestFingerprint;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.counterparty.CounterpartyFingerprint;

/** Aggregate root: an accepted security event. Raw contact details are never kept, only their fingerprint. */
public final class SecurityEvent {
    /** Producers deliver through an outbox; anything older is too stale to influence decisions safely. */
    public static final Duration MAX_DELIVERY_DELAY = Duration.ofDays(30);
    static final Duration CLOCK_SKEW = Duration.ofSeconds(5);

    private final WorkloadIdentity source;
    private final UUID eventId;
    private final UserId user;
    private final SecurityEventType type;
    private final Instant occurredAt;
    private final Instant receivedAt;
    private final RequestFingerprint fingerprint;
    private final CounterpartyFingerprint newPhone;

    private SecurityEvent(WorkloadIdentity source, UUID eventId, UserId user, SecurityEventType type, Instant occurredAt, Instant receivedAt,
            RequestFingerprint fingerprint, CounterpartyFingerprint newPhone) {
        if (source == null || eventId == null || user == null || type == null || occurredAt == null || receivedAt == null || fingerprint == null) {
            throw new InvalidValue("security event");
        }
        this.source = source;
        this.eventId = eventId;
        this.user = user;
        this.type = type;
        this.occurredAt = occurredAt;
        this.receivedAt = receivedAt;
        this.fingerprint = fingerprint;
        this.newPhone = newPhone;
    }

    public static SecurityEvent accept(SecurityEventReport report, CounterpartyFingerprint newPhone, Instant now) {
        if (report.occurredAt().isAfter(now.plus(CLOCK_SKEW)) || report.occurredAt().isBefore(now.minus(MAX_DELIVERY_DELAY))) {
            throw new InvalidValue("security event time");
        }
        if ((report.newPhone() == null) != (newPhone == null)) throw new InvalidValue("security event phone");
        return new SecurityEvent(report.source(), report.eventId(), report.user(), report.type(), report.occurredAt(), now,
                report.fingerprint(), newPhone);
    }

    public static SecurityEvent restore(WorkloadIdentity source, UUID eventId, UserId user, SecurityEventType type, Instant occurredAt,
            Instant receivedAt, RequestFingerprint fingerprint, CounterpartyFingerprint newPhone) {
        return new SecurityEvent(source, eventId, user, type, occurredAt, receivedAt, fingerprint, newPhone);
    }

    /** Producers retry until acknowledged; a retry must be byte-for-byte the same event. */
    public SecurityEvent replay(RequestFingerprint retried) {
        if (!fingerprint.equals(retried)) throw new SecurityEventRejected.IdempotencyConflict();
        return this;
    }

    public WorkloadIdentity source() { return source; }
    public UUID eventId() { return eventId; }
    public UserId user() { return user; }
    public SecurityEventType type() { return type; }
    public Instant occurredAt() { return occurredAt; }
    public Instant receivedAt() { return receivedAt; }
    public RequestFingerprint fingerprint() { return fingerprint; }
    public Optional<CounterpartyFingerprint> newPhone() { return Optional.ofNullable(newPhone); }
}
