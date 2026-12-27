package ua.obs.antifraud.interfaces.grpc;

import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.boot.context.properties.ConfigurationProperties;
import ua.obs.antifraud.domain.WorkloadIdentity;

/**
 * Which workloads may call what. Each list is separate: authentication callers, operator workloads, security
 * event sources and payment callers. An empty list denies its methods to everyone.
 */
@ConfigurationProperties("fraud.access")
public record WorkloadAccessProperties(Set<String> riskCallers, Set<String> operators, Set<String> eventSources, Set<String> paymentCallers) {
    public WorkloadAccessProperties {
        riskCallers = riskCallers == null ? Set.of() : Set.copyOf(riskCallers);
        operators = operators == null ? Set.of() : Set.copyOf(operators);
        eventSources = eventSources == null ? Set.of() : Set.copyOf(eventSources);
        paymentCallers = paymentCallers == null ? Set.of() : Set.copyOf(paymentCallers);
    }

    Set<WorkloadIdentity> eventSourceWorkloads() {
        return identities(eventSources);
    }

    Set<WorkloadIdentity> paymentWorkloads() {
        return identities(paymentCallers);
    }

    Set<WorkloadIdentity> callers() {
        return identities(riskCallers);
    }

    Set<WorkloadIdentity> operatorWorkloads() {
        return identities(operators);
    }

    private static Set<WorkloadIdentity> identities(Set<String> uris) {
        return uris.stream().map(WorkloadIdentity::new).collect(Collectors.toUnmodifiableSet());
    }
}
