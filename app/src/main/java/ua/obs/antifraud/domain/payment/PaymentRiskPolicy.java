package ua.obs.antifraud.domain.payment;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.counterparty.CounterpartyFingerprint;
import ua.obs.antifraud.domain.policy.PolicyRevision;
import ua.obs.antifraud.domain.policy.RuleMode;

/**
 * The deterministic payment risk policy. Rules run in a fixed order and can only escalate; rules named in
 * {@code shadowRules} only record. Blocks are always enforced. Every hold must be reviewed before its deadline
 * or the payment is rejected: a hold never turns into a release by itself.
 */
public final class PaymentRiskPolicy {
    private final Duration lookback;
    private final Duration securityChangeWindow;
    private final Duration riskyLoginWindow;
    private final Duration fanOutWindow;
    private final Duration reviewDeadline;
    private final List<Rule> rules;
    private final boolean hasShadow;
    private final PolicyRevision revision;
    private final String summary;

    private record Rule(PaymentRule rule, RuleMode mode) { }

    public PaymentRiskPolicy(Duration lookback, Duration securityChangeWindow, Duration riskyLoginWindow, int amountMultiplier,
            int minimumHistory, Duration fanOutWindow, int fanOutHold, int fanOutDeny, Duration reviewDeadline, Set<PaymentSignalCode> shadowRules) {
        if (!between(lookback, Duration.ofDays(7), Duration.ofDays(730)) || !between(securityChangeWindow, Duration.ofHours(1), Duration.ofDays(30))
                || !between(riskyLoginWindow, Duration.ofMinutes(15), Duration.ofDays(1))
                || amountMultiplier < 2 || amountMultiplier > 100 || minimumHistory < 1 || minimumHistory > 1000
                || !between(fanOutWindow, Duration.ofHours(1), Duration.ofDays(7)) || fanOutHold < 2 || fanOutDeny <= fanOutHold
                || fanOutDeny > 1000 || !between(reviewDeadline, Duration.ofMinutes(15), Duration.ofDays(7)) || shadowRules == null
                || shadowRules.contains(PaymentSignalCode.ACTIVE_BLOCK)) {
            throw new InvalidValue("payment risk policy");
        }
        this.lookback = lookback;
        this.securityChangeWindow = securityChangeWindow;
        this.riskyLoginWindow = riskyLoginWindow;
        this.fanOutWindow = fanOutWindow;
        this.reviewDeadline = reviewDeadline;
        var shadow = shadowRules.isEmpty() ? EnumSet.noneOf(PaymentSignalCode.class) : EnumSet.copyOf(shadowRules);
        var assembled = new ArrayList<Rule>();
        for (var rule : List.of(new PaymentRule.ActiveBlock(), new PaymentRule.NewBeneficiaryAfterSecurityChange(securityChangeWindow),
                new PaymentRule.NewBeneficiaryAfterRiskyLogin(), new PaymentRule.AmountAnomaly(amountMultiplier, minimumHistory),
                new PaymentRule.BeneficiaryFanOut(fanOutHold, fanOutDeny))) {
            assembled.add(new Rule(rule, shadow.contains(rule.code()) ? RuleMode.SHADOW : RuleMode.ENFORCED));
        }
        this.rules = List.copyOf(assembled);
        this.hasShadow = !shadow.isEmpty();
        this.summary = "lookback=" + lookback + " security-change-window=" + securityChangeWindow + " risky-login-window=" + riskyLoginWindow
                + " amount-multiplier=" + amountMultiplier
                + " minimum-history=" + minimumHistory + " fan-out-window=" + fanOutWindow + " fan-out=" + fanOutHold + "/" + fanOutDeny
                + " review-deadline=" + reviewDeadline + " shadow=" + shadow.stream().map(Enum::name).sorted().toList();
        this.revision = new PolicyRevision(digest("payment-risk-v1 " + summary));
    }

    public PaymentHistoryQuery historyQuery(PaymentInstruction instruction, CounterpartyFingerprint beneficiary, Instant now) {
        return new PaymentHistoryQuery(instruction.client(), beneficiary, instruction.amount().currency(), now.minus(lookback),
                now.minus(fanOutWindow));
    }

    public PaymentVerdict evaluate(PaymentContext context) {
        var enforced = new ArrayList<PaymentSignal>();
        var shadow = new ArrayList<PaymentSignal>();
        var wouldBe = PaymentDecision.ALLOW;
        for (var rule : rules) {
            var found = rule.rule().evaluate(context);
            if (found.isEmpty()) continue;
            (rule.mode() == RuleMode.SHADOW ? shadow : enforced).add(found.get());
            wouldBe = wouldBe.escalate(found.get().outcome());
        }
        return PaymentVerdict.of(enforced, shadow, hasShadow ? wouldBe : null);
    }

    /** Sensitive changes after this instant count as recent. */
    public Instant securityChangeSince(Instant now) {
        return now.minus(securityChangeWindow);
    }

    /** The submitter's latest login after this instant is the one whose risk carries over to the payment. */
    public Instant riskyLoginSince(Instant now) {
        return now.minus(riskyLoginWindow);
    }

    public boolean enforces(PaymentSignalCode code) {
        return rules.stream().anyMatch(rule -> rule.rule().code() == code && rule.mode() == RuleMode.ENFORCED);
    }

    public Instant reviewDeadline(Instant heldAt) {
        return heldAt.plus(reviewDeadline);
    }

    public PolicyRevision revision() {
        return revision;
    }

    public String summary() {
        return summary;
    }

    private static boolean between(Duration value, Duration min, Duration max) {
        return value != null && value.compareTo(min) >= 0 && value.compareTo(max) <= 0;
    }

    private static String digest(String canonical) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(canonical.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash, 0, 8);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }
}
