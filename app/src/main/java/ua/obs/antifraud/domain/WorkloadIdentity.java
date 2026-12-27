package ua.obs.antifraud.domain;


/** The SPIFFE identity of a calling workload, taken from its verified mTLS certificate. */
public record WorkloadIdentity(String uri) {
    private static final String SCHEME = "spiffe://";

    public WorkloadIdentity {
        BoundedText.required(uri, 512, "workload identity");
        if (!uri.startsWith(SCHEME) || uri.length() == SCHEME.length()) throw new InvalidValue("workload identity");
    }
}
