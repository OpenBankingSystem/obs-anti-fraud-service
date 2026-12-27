package ua.obs.antifraud.domain.block;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.RequestFingerprint;

/** A block a protection policy decided to place, keyed by the event that triggered it. */
public record AutomaticBlock(AutomaticTrigger trigger, IdempotencyKey idempotencyKey, BlockSubject subject, BlockEffect effect,
        Instant expiresAt, CaseReference caseReference) {
    public AutomaticBlock {
        if (trigger == null || idempotencyKey == null || subject == null || effect == null || expiresAt == null || caseReference == null) {
            throw new InvalidValue("automatic block");
        }
        expiresAt = expiresAt.truncatedTo(ChronoUnit.MICROS);
    }

    public RequestFingerprint fingerprint() {
        return RequestFingerprint.of("obs.antifraud.automatic-block.v1", trigger.name(), idempotencyKey.value(), subject.describe(),
                effect.name(), expiresAt.getEpochSecond() + "." + expiresAt.getNano(), caseReference.value());
    }
}
