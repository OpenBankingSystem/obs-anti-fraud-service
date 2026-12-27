package ua.obs.antifraud.domain.block;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.RequestFingerprint;

/** An operator's request to place a block, bound to the operator workload's idempotency key. */
public record BlockPlacement(Actor placedBy, IdempotencyKey idempotencyKey, BlockSubject subject, BlockEffect effect,
        Instant expiresAt, CaseReference caseReference) {
    public BlockPlacement {
        if (placedBy == null || idempotencyKey == null || subject == null || effect == null || expiresAt == null || caseReference == null) {
            throw new InvalidValue("block placement");
        }
        expiresAt = expiresAt.truncatedTo(ChronoUnit.MICROS);
    }

    public RequestFingerprint fingerprint() {
        return RequestFingerprint.of("obs.antifraud.block-placement.v1", idempotencyKey.value(), placedBy.employee().toString(),
                subject.describe(), effect.name(), expiresAt.getEpochSecond() + "." + expiresAt.getNano(), caseReference.value());
    }
}
