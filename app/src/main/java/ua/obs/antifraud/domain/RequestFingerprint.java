package ua.obs.antifraud.domain;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/** SHA-256 of a request's canonical content. A retry must match it exactly to receive the original decision. */
public record RequestFingerprint(byte[] digest) {
    public RequestFingerprint {
        if (digest == null || digest.length != 32) throw new InvalidValue("request fingerprint");
        digest = digest.clone();
    }

    /** Length-prefixed UTF-8 fields, so no two different field lists can produce the same input. */
    public static RequestFingerprint of(String... fields) {
        try {
            var sha256 = MessageDigest.getInstance("SHA-256");
            for (String field : fields) {
                byte[] bytes = field.getBytes(StandardCharsets.UTF_8);
                sha256.update(ByteBuffer.allocate(Integer.BYTES).putInt(bytes.length).array());
                sha256.update(bytes);
            }
            return new RequestFingerprint(sha256.digest());
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }

    @Override public byte[] digest() {
        return digest.clone();
    }

    @Override public boolean equals(Object other) {
        return other instanceof RequestFingerprint fingerprint && MessageDigest.isEqual(digest, fingerprint.digest);
    }

    @Override public int hashCode() {
        return Arrays.hashCode(digest);
    }

    @Override public String toString() {
        return "RequestFingerprint[redacted]";
    }
}
