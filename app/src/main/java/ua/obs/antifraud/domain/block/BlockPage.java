package ua.obs.antifraud.domain.block;

import java.util.List;
import java.util.Optional;

public record BlockPage(List<Block> blocks, Optional<BlockId> next) {
    public BlockPage {
        blocks = List.copyOf(blocks);
    }
}
