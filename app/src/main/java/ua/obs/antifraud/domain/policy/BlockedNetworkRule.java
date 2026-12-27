package ua.obs.antifraud.domain.policy;

import java.util.List;
import java.util.Optional;
import ua.obs.antifraud.domain.network.IpNetwork;

/** Hard denial for networks blocked in reviewed deployment configuration, regardless of history. */
public record BlockedNetworkRule(List<IpNetwork> networks) implements RiskRule {
    public BlockedNetworkRule {
        networks = List.copyOf(networks);
    }

    @Override public SignalCode code() {
        return SignalCode.BLOCKED_NETWORK;
    }

    @Override public Optional<RiskSignal> evaluate(RiskContext context) {
        return networks.stream().anyMatch(network -> network.contains(context.attempt().clientAddress()))
                ? Optional.of(new RiskSignal(code(), RiskDecision.DENY))
                : Optional.empty();
    }
}
