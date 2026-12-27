package ua.obs.antifraud.domain.policy;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.network.IpNetwork;

/**
 * Rules evaluated for evidence only, so changes can be measured on real traffic before they decide anything.
 * <ul>
 *   <li>{@code demoted}: configured rules taken out of enforcement, e.g. to roll out a new rule;</li>
 *   <li>candidates: proposed replacements for a rule that stays enforced: new thresholds, or a complete new
 *       blocklist. A {@code null} candidate means none.</li>
 * </ul>
 * Operator blocks cannot be demoted: configuration must never silently disarm a deliberate human decision.
 */
public record ShadowRules(Set<SignalCode> demoted, List<IpNetwork> blockedNetworks, Threshold userAttempts,
        Threshold networkAttempts, Threshold networkAccounts) {
    public static final ShadowRules NONE = new ShadowRules(Set.of(), null, null, null, null);

    public ShadowRules {
        demoted = demoted == null || demoted.isEmpty() ? Set.of() : Set.copyOf(EnumSet.copyOf(demoted));
        blockedNetworks = blockedNetworks == null ? null : List.copyOf(blockedNetworks);
        if (demoted.contains(SignalCode.OPERATOR_BLOCK)) throw new InvalidValue("shadow rules");
        // A rule is either demoted or challenged by a candidate; with both, "what would change" is ambiguous.
        if ((blockedNetworks != null && demoted.contains(SignalCode.BLOCKED_NETWORK))
                || (userAttempts != null && demoted.contains(SignalCode.USER_VELOCITY))
                || (networkAttempts != null && demoted.contains(SignalCode.NETWORK_VELOCITY))
                || (networkAccounts != null && demoted.contains(SignalCode.NETWORK_ACCOUNT_FAN_OUT))) {
            throw new InvalidValue("shadow rules");
        }
    }

    String summary() {
        var parts = new ArrayList<String>();
        if (!demoted.isEmpty()) parts.add("demoted=" + demoted.stream().map(Enum::name).sorted().toList());
        if (blockedNetworks != null) parts.add("blocked-networks=" + blockedNetworks.size());
        if (userAttempts != null) parts.add("user-attempts=" + userAttempts.stepUpAt() + "/" + userAttempts.denyAt());
        if (networkAttempts != null) parts.add("network-attempts=" + networkAttempts.stepUpAt() + "/" + networkAttempts.denyAt());
        if (networkAccounts != null) parts.add("network-accounts=" + networkAccounts.stepUpAt() + "/" + networkAccounts.denyAt());
        return parts.isEmpty() ? "none" : String.join(" ", parts);
    }
}
