package ua.obs.antifraud.domain.assessment;

import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.RequestFingerprint;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.attempt.AuthenticationAttempt;

/** A caller's request to assess one authentication attempt under one idempotency key. */
public record AssessmentRequest(WorkloadIdentity caller, IdempotencyKey idempotencyKey, AuthenticationAttempt attempt) {
    public AssessmentRequest {
        if (caller == null || idempotencyKey == null || attempt == null) throw new InvalidValue("assessment request");
    }

    /**
     * Covers every field, including untrusted signals, so a key can never be replayed with altered content.
     * Fields are length-prefixed; the address is normalized, so equivalent IPv6 spellings are one request.
     */
    public RequestFingerprint fingerprint() {
        return RequestFingerprint.of("obs.antifraud.assessment-request.v2", idempotencyKey.value(), attempt.user().toString(),
                attempt.id().toString(), attempt.attemptedAt().getEpochSecond() + "." + attempt.attemptedAt().getNano(),
                attempt.clientAddress().toString(), attempt.application().value(), attempt.signals().deviceReference(),
                attempt.signals().userAgent());
    }
}
