package ua.obs.antifraud.domain.security;

import static org.assertj.core.api.Assertions.*;
import static ua.obs.antifraud.domain.DomainFixtures.*;

import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.counterparty.CounterpartyIdentifier;
import ua.obs.antifraud.domain.counterparty.IdentifierKind;

class SecurityEventTest {
    final UserId user = new UserId(uuid7());

    @Test void acceptsLateDeliveryWithinThirtyDaysButNothingFromTheFuture() {
        var event = SecurityEvent.accept(report(SecurityEventType.CREDENTIAL_SET, NOW.minus(Duration.ofDays(29)), null), null, NOW);
        assertThat(event.receivedAt()).isEqualTo(NOW);
        assertThatThrownBy(() -> SecurityEvent.accept(report(SecurityEventType.CREDENTIAL_SET, NOW.minus(Duration.ofDays(31)), null), null, NOW))
                .isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> SecurityEvent.accept(report(SecurityEventType.CREDENTIAL_SET, NOW.plusSeconds(6), null), null, NOW))
                .isInstanceOf(InvalidValue.class);
    }

    @Test void onlyAContactChangeCarriesANewPhone() {
        var phone = CounterpartyIdentifier.parse(IdentifierKind.PHONE, "+380671234567", false);
        assertThat(report(SecurityEventType.CONTACT_CHANGED, NOW, phone).newPhone()).isEqualTo(phone);
        assertThatThrownBy(() -> report(SecurityEventType.CREDENTIAL_SET, NOW, phone)).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> report(SecurityEventType.CONTACT_CHANGED, NOW,
                CounterpartyIdentifier.parse(IdentifierKind.CARD, "4111111111111111", false))).isInstanceOf(InvalidValue.class);
    }

    @Test void blockingIsRecordedButIsNotATakeoverSign() {
        assertThat(SecurityEventType.IDENTITY_BLOCKED.sensitive()).isFalse();
        assertThat(SecurityEventType.SECOND_FACTOR_ENROLLED.sensitive()).isTrue();
    }

    @Test void aReusedEventIdMustCarryTheSameContent() {
        var report = report(SecurityEventType.CREDENTIAL_SET, NOW, null);
        var event = SecurityEvent.accept(report, null, NOW);
        assertThat(event.replay(report.fingerprint())).isSameAs(event);
        var other = new SecurityEventReport(report.source(), report.eventId(), user, SecurityEventType.SECOND_FACTOR_ENROLLED, NOW, null);
        assertThatThrownBy(() -> event.replay(other.fingerprint())).isInstanceOf(SecurityEventRejected.IdempotencyConflict.class);
    }

    private SecurityEventReport report(SecurityEventType type, Instant at, CounterpartyIdentifier phone) {
        return new SecurityEventReport(AUTH, uuid7(), user, type, at, phone);
    }
}
