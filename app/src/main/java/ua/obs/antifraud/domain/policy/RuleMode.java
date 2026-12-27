package ua.obs.antifraud.domain.policy;

/** Enforced rules decide; shadow rules only record what they would have demanded. */
public enum RuleMode {
    ENFORCED, SHADOW
}
