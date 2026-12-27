package ua.obs.antifraud.domain.block;

import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.counterparty.CounterpartyFingerprint;
import ua.obs.antifraud.domain.network.IpAddress;

/**
 * A page of blocks, newest first. Filter by a customer, by an address to find every network block covering
 * it, or by a counterparty identifier; {@code after} is the last block of the previous page.
 */
public record BlockQuery(UserId user, IpAddress address, CounterpartyFingerprint counterparty, boolean includeInactive, int pageSize,
        BlockId after) {
    public static final int DEFAULT_PAGE_SIZE = 50;
    public static final int MAX_PAGE_SIZE = 100;

    public BlockQuery {
        int filters = (user == null ? 0 : 1) + (address == null ? 0 : 1) + (counterparty == null ? 0 : 1);
        if (filters > 1 || pageSize < 1 || pageSize > MAX_PAGE_SIZE) throw new InvalidValue("block query");
    }
}
