package ua.obs.antifraud.domain.block;

import java.util.Set;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.counterparty.CounterpartyFingerprint;
import ua.obs.antifraud.domain.network.IpAddress;

/** The subjects of one decision whose blocks must be consulted. Absent parts are {@code null} or empty. */
public record BlockLookup(UserId user, IpAddress address, Set<CounterpartyFingerprint> counterparties) {
    public BlockLookup {
        counterparties = counterparties == null ? Set.of() : Set.copyOf(counterparties);
    }

    public static BlockLookup forAttempt(UserId user, IpAddress address) {
        return new BlockLookup(user, address, Set.of());
    }

    public boolean matches(BlockSubject subject) {
        return (user != null && subject.coversUser(user)) || (address != null && subject.coversAddress(address))
                || counterparties.stream().anyMatch(subject::coversCounterparty);
    }
}
