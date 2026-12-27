package ua.obs.antifraud.domain.block;

import ua.obs.antifraud.domain.InvalidValue;

/** Who placed a block: an employee through an operator workload, or a protection policy of this service. */
public sealed interface BlockOrigin {
    record Operator(Actor actor) implements BlockOrigin {
        public Operator {
            if (actor == null) throw new InvalidValue("block origin");
        }
    }

    record Policy(AutomaticTrigger trigger) implements BlockOrigin {
        public Policy {
            if (trigger == null) throw new InvalidValue("block origin");
        }
    }
}
