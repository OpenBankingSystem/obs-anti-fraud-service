package ua.obs.antifraud.domain.block;

import java.util.UUID;
import ua.obs.antifraud.domain.BoundedText;
import ua.obs.antifraud.domain.InvalidValue;

/**
 * The bank employee on whose behalf an operator workload acts. The workload authenticates the employee and
 * asserts this identifier; it is attribution, never a substitute for the workload's mTLS identity.
 */
public record EmployeeId(UUID value) {
    public EmployeeId {
        if (value == null || value.variant() != 2) throw new InvalidValue("employee");
    }

    public static EmployeeId parse(String value) {
        BoundedText.required(value, 36, "employee");
        UUID id;
        try {
            id = UUID.fromString(value);
        } catch (IllegalArgumentException ex) {
            throw new InvalidValue("employee");
        }
        if (!id.toString().equals(value)) throw new InvalidValue("employee");
        return new EmployeeId(id);
    }

    @Override public String toString() {
        return value.toString();
    }
}
