package ua.obs.antifraud.domain.block;

import java.util.regex.Pattern;
import ua.obs.antifraud.domain.InvalidValue;

/**
 * The incident or case that justifies an operator action, e.g. {@code FRAUD-2026-0142}. Deliberately an
 * identifier, not free text, so names, card numbers or notes about customers cannot end up in this store.
 */
public record CaseReference(String value) {
    private static final Pattern FORMAT = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:/#-]{0,127}");

    public CaseReference {
        if (value == null || !FORMAT.matcher(value).matches()) throw new InvalidValue("case reference");
    }
}
