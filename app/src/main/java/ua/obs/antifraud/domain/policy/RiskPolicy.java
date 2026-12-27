package ua.obs.antifraud.domain.policy;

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
import java.util.function.ToIntFunction;
import java.util.stream.Stream;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.attempt.AuthenticationAttempt;
import ua.obs.antifraud.domain.network.IpNetwork;

/**
 * The deterministic authentication risk policy. Rules run in a fixed order and can only escalate. Shadow
 * rules run alongside without affecting the decision. The revision is derived from the effective
 * configuration, so every decision records which policy made it.
 */
public final class RiskPolicy {
    static final Duration MIN_WINDOW = Duration.ofSeconds(30);
    static final Duration MAX_WINDOW = Duration.ofHours(24);
    static final Duration MIN_DECISION_LIFETIME = Duration.ofSeconds(30);
    static final Duration MAX_DECISION_LIFETIME = Duration.ofMinutes(5);

    private final Duration window;
    private final Duration decisionLifetime;
    private final AssurancePolicy stepUpAssurance;
    private final int userCeiling;
    private final int networkCeiling;
    private final List<PolicyRule> rules;
    private final Set<SignalCode> shadowed;
    private final PolicyRevision revision;
    private final String summary;

    public RiskPolicy(Duration window, Duration decisionLifetime, AssurancePolicy stepUpAssurance, List<IpNetwork> blockedNetworks,
            Threshold userAttempts, Threshold networkAttempts, Threshold networkAccounts) {
        this(window, decisionLifetime, stepUpAssurance, blockedNetworks, userAttempts, networkAttempts, networkAccounts, ShadowRules.NONE);
    }

    public RiskPolicy(Duration window, Duration decisionLifetime, AssurancePolicy stepUpAssurance, List<IpNetwork> blockedNetworks,
            Threshold userAttempts, Threshold networkAttempts, Threshold networkAccounts, ShadowRules shadow) {
        if (window == null || window.compareTo(MIN_WINDOW) < 0 || window.compareTo(MAX_WINDOW) > 0) throw new InvalidValue("policy window");
        if (decisionLifetime == null || decisionLifetime.compareTo(MIN_DECISION_LIFETIME) < 0
                || decisionLifetime.compareTo(MAX_DECISION_LIFETIME) > 0) {
            throw new InvalidValue("decision lifetime");
        }
        if (stepUpAssurance == null || blockedNetworks == null || userAttempts == null || networkAttempts == null
                || networkAccounts == null || shadow == null) {
            throw new InvalidValue("risk policy");
        }
        this.window = window;
        this.decisionLifetime = decisionLifetime;
        this.stepUpAssurance = stepUpAssurance;
        // Counting stops at the highest denial threshold in play, enforced or shadow: more cannot change a decision.
        this.userCeiling = ceiling(userAttempts, shadow.userAttempts());
        this.networkCeiling = ceiling(networkAttempts, shadow.networkAttempts());
        // Distinct accounts are counted among the network's most recent attempts, up to the network ceiling.
        if (Stream.of(networkAccounts, shadow.networkAccounts()).anyMatch(t -> t != null && t.denyAt() > networkCeiling)) {
            throw new InvalidValue("network account threshold");
        }
        var assembled = new ArrayList<PolicyRule>();
        add(assembled, shadow, new BlockedNetworkRule(blockedNetworks),
                shadow.blockedNetworks() == null ? null : new BlockedNetworkRule(shadow.blockedNetworks()));
        add(assembled, shadow, new OperatorBlockRule(), null);
        add(assembled, shadow, velocity(SignalCode.USER_VELOCITY, userAttempts, VelocitySnapshot::userAttempts),
                velocity(SignalCode.USER_VELOCITY, shadow.userAttempts(), VelocitySnapshot::userAttempts));
        add(assembled, shadow, velocity(SignalCode.NETWORK_VELOCITY, networkAttempts, VelocitySnapshot::networkAttempts),
                velocity(SignalCode.NETWORK_VELOCITY, shadow.networkAttempts(), VelocitySnapshot::networkAttempts));
        add(assembled, shadow, velocity(SignalCode.NETWORK_ACCOUNT_FAN_OUT, networkAccounts, VelocitySnapshot::networkAccounts),
                velocity(SignalCode.NETWORK_ACCOUNT_FAN_OUT, shadow.networkAccounts(), VelocitySnapshot::networkAccounts));
        this.rules = List.copyOf(assembled);
        var shadowCodes = EnumSet.noneOf(SignalCode.class);
        rules.stream().filter(rule -> rule.mode() == RuleMode.SHADOW).forEach(rule -> shadowCodes.add(rule.rule().code()));
        this.shadowed = Set.copyOf(shadowCodes);
        this.summary = "window=" + window + " decision-lifetime=" + decisionLifetime + " step-up=" + stepUpAssurance.id()
                + " user-attempts=" + limits(userAttempts) + " network-attempts=" + limits(networkAttempts)
                + " network-accounts=" + limits(networkAccounts) + " blocked-networks=" + blockedNetworks.size()
                + " shadow=[" + shadow.summary() + "]";
        this.revision = new PolicyRevision(digest("authentication-risk-v3 " + summary + " blocked=" + sorted(blockedNetworks)
                + " shadow-blocked=" + (shadow.blockedNetworks() == null ? "none" : sorted(shadow.blockedNetworks()))));
    }

    public VelocityQuery velocityQuery(AuthenticationAttempt attempt, Instant now) {
        return new VelocityQuery(attempt.user(), attempt.network(), now.minus(window), userCeiling, networkCeiling);
    }

    public Verdict evaluate(RiskContext context) {
        var enforced = new ArrayList<RiskSignal>();
        var shadow = new ArrayList<RiskSignal>();
        var wouldBe = RiskDecision.ALLOW;
        for (var policyRule : rules) {
            var found = policyRule.rule().evaluate(context);
            if (found.isEmpty()) continue;
            var signal = found.get();
            if (policyRule.mode() == RuleMode.SHADOW) {
                shadow.add(signal);
                wouldBe = wouldBe.escalate(signal.outcome());
            } else {
                enforced.add(signal);
                // An enforced rule with a shadow counterpart is replaced by it in the would-be decision.
                if (!shadowed.contains(signal.code())) wouldBe = wouldBe.escalate(signal.outcome());
            }
        }
        return Verdict.of(enforced, stepUpAssurance, shadowed.isEmpty() ? null : new ShadowVerdict(wouldBe, shadow));
    }

    public Instant validUntil(Instant decidedAt) {
        return decidedAt.plus(decisionLifetime);
    }

    public PolicyRevision revision() {
        return revision;
    }

    public List<PolicyRule> rules() {
        return rules;
    }

    /** Thresholds and sizes only; blocked network contents are not echoed. */
    public String summary() {
        return summary;
    }

    private static void add(List<PolicyRule> rules, ShadowRules shadow, RiskRule configured, RiskRule candidate) {
        rules.add(new PolicyRule(configured, shadow.demoted().contains(configured.code()) ? RuleMode.SHADOW : RuleMode.ENFORCED));
        if (candidate != null) rules.add(new PolicyRule(candidate, RuleMode.SHADOW));
    }

    private static VelocityRule velocity(SignalCode code, Threshold threshold, ToIntFunction<VelocitySnapshot> measure) {
        return threshold == null ? null : new VelocityRule(code, threshold, measure);
    }

    private static int ceiling(Threshold enforced, Threshold candidate) {
        return candidate == null ? enforced.denyAt() : Math.max(enforced.denyAt(), candidate.denyAt());
    }

    private static String limits(Threshold threshold) {
        return threshold.stepUpAt() + "/" + threshold.denyAt();
    }

    private static String sorted(List<IpNetwork> networks) {
        return String.join(",", networks.stream().map(IpNetwork::toString).distinct().sorted().toList());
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
