package ua.obs.antifraud.domain.block;

import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.WorkloadIdentity;

/** Who performed an operator action: the verified workload and the employee it vouches for. */
public record Actor(WorkloadIdentity workload, EmployeeId employee) {
    public Actor {
        if (workload == null || employee == null) throw new InvalidValue("actor");
    }
}
