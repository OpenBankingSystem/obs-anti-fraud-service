package ua.obs.antifraud.infrastructure.identifiers;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;
import ua.obs.antifraud.domain.counterparty.CounterpartyFingerprint;
import ua.obs.antifraud.domain.counterparty.CounterpartyIdentifier;
import ua.obs.antifraud.domain.counterparty.IdentifierFingerprints;

/** HMAC-SHA256 over the identifier's canonical form. Account and phone spaces are small; an unkeyed hash would not protect them. */
@Component
class HmacIdentifierFingerprints implements IdentifierFingerprints {
    private final SecretKeySpec key;

    HmacIdentifierFingerprints(IdentifierProperties properties) {
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(properties.key() == null ? "" : properties.key());
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException("FRAUD_IDENTIFIER_KEY must be base64");
        }
        if (bytes.length < 32) throw new IllegalStateException("FRAUD_IDENTIFIER_KEY must hold at least 32 bytes");
        this.key = new SecretKeySpec(bytes, "HmacSHA256");
    }

    @Override public CounterpartyFingerprint of(CounterpartyIdentifier identifier) {
        try {
            var mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            return new CounterpartyFingerprint(identifier.kind(), mac.doFinal(identifier.canonical().getBytes(StandardCharsets.UTF_8)),
                    identifier.hint());
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException(ex);
        }
    }
}
