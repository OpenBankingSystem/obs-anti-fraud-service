package ua.obs.antifraud.domain.security;

import java.time.Instant;
import java.util.UUID;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.RequestFingerprint;
import ua.obs.antifraud.domain.Uuid7;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.counterparty.CounterpartyIdentifier;
import ua.obs.antifraud.domain.counterparty.IdentifierKind;

/**
 * A producer's report of one security event, identified by the producer's own event ID. A new phone may
 * accompany {@code CONTACT_CHANGED}; it is only ever fingerprinted.
 */
public record SecurityEventReport(WorkloadIdentity source, UUID eventId, UserId user, SecurityEventType type, Instant occurredAt,
        CounterpartyIdentifier newPhone) {
    public SecurityEventReport {
        if (source == null || user == null || type == null || occurredAt == null) throw new InvalidValue("security event");
        Uuid7.require(eventId, "security event");
        if (newPhone != null && (type != SecurityEventType.CONTACT_CHANGED || newPhone.kind() != IdentifierKind.PHONE)) {
            throw new InvalidValue("security event phone");
        }
    }

    public RequestFingerprint fingerprint() {
        return RequestFingerprint.of("obs.antifraud.security-event.v1", eventId.toString(), user.toString(), type.name(),
                occurredAt.getEpochSecond() + "." + occurredAt.getNano(), newPhone == null ? "" : newPhone.canonical());
    }
}
