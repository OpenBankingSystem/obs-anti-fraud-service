package ua.obs.antifraud.application;

import ua.obs.antifraud.domain.block.Block;

/** Operational counters for operator actions; never the blocked customer or network. */
public interface BlockTelemetry {
    void placed(Block block);

    void lifted(Block block);
}
