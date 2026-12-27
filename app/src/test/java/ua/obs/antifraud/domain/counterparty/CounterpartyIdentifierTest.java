package ua.obs.antifraud.domain.counterparty;

import static org.assertj.core.api.Assertions.*;
import static ua.obs.antifraud.domain.counterparty.IdentifierKind.*;

import java.util.List;
import org.junit.jupiter.api.Test;
import ua.obs.antifraud.domain.InvalidValue;

class CounterpartyIdentifierTest {
    @Test void normalizesAccountsAndChecksIbanDigitsOnlyForWatchlists() {
        var spaced = CounterpartyIdentifier.parse(ACCOUNT, "ua21 3223 1300 0002 6007 2335 6600 1", true);
        assertThat(spaced.canonical()).isEqualTo("ACCOUNT:UA213223130000026007233566001");
        assertThat(spaced.hint()).isEqualTo("UA…6001");
        assertThatThrownBy(() -> CounterpartyIdentifier.parse(ACCOUNT, "UA223223130000026007233566001", true)).isInstanceOf(InvalidValue.class);
        // A payment is not rejected here for a bad checksum: validating payments is the payment service's job.
        assertThat(CounterpartyIdentifier.parse(ACCOUNT, "UA223223130000026007233566001", false).canonical())
                .isEqualTo("ACCOUNT:UA223223130000026007233566001");
        assertThat(CounterpartyIdentifier.parse(ACCOUNT, "12345678901", true).canonical()).isEqualTo("ACCOUNT:12345678901");
        for (String invalid : List.of("", "UA1", "UA21-3223", "x".repeat(65)))
            assertThatThrownBy(() -> CounterpartyIdentifier.parse(ACCOUNT, invalid, true)).as(invalid).isInstanceOf(InvalidValue.class);
    }

    @Test void verifiesEdrpouAndRnokppCheckDigitsAgainstRealCodes() {
        for (String edrpou : List.of("14360570", "00032129", "40075815", "20077720", "21560045", "00032106"))
            assertThat(CounterpartyIdentifier.validEdrpou(edrpou)).as(edrpou).isTrue();
        assertThat(CounterpartyIdentifier.validEdrpou("14360571")).isFalse();
        assertThat(CounterpartyIdentifier.validRnokpp("3184710691")).isTrue();
        assertThat(CounterpartyIdentifier.validRnokpp("3184710692")).isFalse();
        // Customers who refused an RNOKPP are paid with ten zeros, which the checksum accepts.
        assertThat(CounterpartyIdentifier.validRnokpp("0000000000")).isTrue();
        assertThat(CounterpartyIdentifier.parse(TAX_ID, "14360570", true).hint()).isEqualTo("…570");
        assertThat(CounterpartyIdentifier.parse(TAX_ID, "123456789", true).canonical()).isEqualTo("TAX_ID:123456789");
        assertThatThrownBy(() -> CounterpartyIdentifier.parse(TAX_ID, "14360571", true)).isInstanceOf(InvalidValue.class);
        assertThat(CounterpartyIdentifier.parse(TAX_ID, "14360571", false).canonical()).isEqualTo("TAX_ID:14360571");
        for (String invalid : List.of("1234567", "12345678901", "1436057O"))
            assertThatThrownBy(() -> CounterpartyIdentifier.parse(TAX_ID, invalid, false)).as(invalid).isInstanceOf(InvalidValue.class);
    }

    @Test void normalizesUkrainianAndInternationalPhones() {
        for (String phone : List.of("067 123 45 67", "+380 (67) 123-45-67", "380671234567", "+380671234567"))
            assertThat(CounterpartyIdentifier.parse(PHONE, phone, true).canonical()).as(phone).isEqualTo("PHONE:+380671234567");
        assertThat(CounterpartyIdentifier.parse(PHONE, "+48 601 234 567", true).canonical()).isEqualTo("PHONE:+48601234567");
        assertThat(CounterpartyIdentifier.parse(PHONE, "+380671234567", true).hint()).isEqualTo("+380…4567");
        for (String invalid : List.of("12345", "+0123456789", "phone"))
            assertThatThrownBy(() -> CounterpartyIdentifier.parse(PHONE, invalid, true)).as(invalid).isInstanceOf(InvalidValue.class);
    }

    @Test void acceptsOnlyLuhnValidCardsAndNeverPrintsThem() {
        var card = CounterpartyIdentifier.parse(CARD, "4111 1111 1111 1111", true);
        assertThat(card.hint()).isEqualTo("…1111");
        assertThat(card).hasToString("CounterpartyIdentifier[CARD …1111]");
        assertThatThrownBy(() -> CounterpartyIdentifier.parse(CARD, "4111111111111112", true)).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> CounterpartyIdentifier.parse(CARD, "411111111111", true)).isInstanceOf(InvalidValue.class);
    }
}
