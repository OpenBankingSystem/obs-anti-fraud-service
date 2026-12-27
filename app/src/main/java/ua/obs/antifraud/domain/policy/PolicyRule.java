package ua.obs.antifraud.domain.policy;

import ua.obs.antifraud.domain.InvalidValue;

public record PolicyRule(RiskRule rule, RuleMode mode) {
    public PolicyRule {
        if (rule == null || mode == null) throw new InvalidValue("policy rule");
    }
}
