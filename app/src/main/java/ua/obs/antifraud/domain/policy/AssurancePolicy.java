package ua.obs.antifraud.domain.policy;

import java.util.Set;
import ua.obs.antifraud.domain.InvalidValue;

/** An assurance policy that Auth and MFA both implement. Unknown identifiers can never reach a caller. */
public record AssurancePolicy(String id) {
    private static final Set<String> RECOGNIZED = Set.of("customer-login-mfa-v1");
    public static final AssurancePolicy CUSTOMER_LOGIN_MFA_V1 = new AssurancePolicy("customer-login-mfa-v1");

    public AssurancePolicy {
        if (id == null || !RECOGNIZED.contains(id)) throw new InvalidValue("assurance policy");
    }
}
