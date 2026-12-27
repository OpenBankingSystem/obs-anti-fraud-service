package ua.obs.antifraud.domain;


/** Caller-scoped retry key. It must not contain credentials or personal data. */
public record IdempotencyKey(String value) {
    public IdempotencyKey {
        BoundedText.required(value, 128, "idempotency key");
    }
}
