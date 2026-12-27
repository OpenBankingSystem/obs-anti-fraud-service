package ua.obs.antifraud.domain.policy;

import java.util.regex.Pattern;
import ua.obs.antifraud.domain.InvalidValue;

/** Identifies the exact policy configuration that produced a decision, for audit and threshold tuning. */
public record PolicyRevision(String value) {
    private static final Pattern FORMAT = Pattern.compile("[a-z0-9-]{1,64}");

    public PolicyRevision {
        if (value == null || !FORMAT.matcher(value).matches()) throw new InvalidValue("policy revision");
    }
}
