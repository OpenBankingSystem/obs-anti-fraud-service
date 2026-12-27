package ua.obs.antifraud.interfaces.grpc;

import io.grpc.Context;
import io.grpc.Contexts;
import io.grpc.Grpc;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.net.ssl.SSLSession;
import org.springframework.core.annotation.Order;
import org.springframework.grpc.server.GlobalServerInterceptor;
import org.springframework.stereotype.Component;
import ua.obs.antifraud.api.v1.AuthenticationRiskServiceGrpc;
import ua.obs.antifraud.api.v1.PaymentRiskServiceGrpc;
import ua.obs.antifraud.api.v1.RiskControlServiceGrpc;
import ua.obs.antifraud.api.v1.SecurityEventServiceGrpc;
import ua.obs.antifraud.domain.WorkloadIdentity;

/** Authenticates the peer by its single SPIFFE URI SAN and authorizes it per method before any handler runs. */
@Component
@GlobalServerInterceptor
@Order(-100)
class WorkloadAuthorizationInterceptor implements ServerInterceptor {
    static final Context.Key<WorkloadIdentity> CALLER = Context.key("verified-workload");
    private final Map<String, Set<WorkloadIdentity>> allowedByMethod;

    WorkloadAuthorizationInterceptor(WorkloadAccessProperties access) {
        // Malformed identities fail startup instead of silently never matching.
        var callers = access.callers();
        var operators = access.operatorWorkloads();
        var allowed = new HashMap<String, Set<WorkloadIdentity>>();
        for (var method : List.of(AuthenticationRiskServiceGrpc.getAssessAuthenticationRiskMethod(),
                AuthenticationRiskServiceGrpc.getReportAuthenticationOutcomeMethod())) {
            allowed.put(method.getFullMethodName(), callers);
        }
        for (var method : RiskControlServiceGrpc.getServiceDescriptor().getMethods()) allowed.put(method.getFullMethodName(), operators);
        allowed.put(SecurityEventServiceGrpc.getRecordSecurityEventMethod().getFullMethodName(), access.eventSourceWorkloads());
        for (var method : PaymentRiskServiceGrpc.getServiceDescriptor().getMethods()) {
            allowed.put(method.getFullMethodName(), access.paymentWorkloads());
        }
        this.allowedByMethod = Map.copyOf(allowed);
    }

    @Override public <ReqT, RespT> ServerCall.Listener<ReqT> interceptCall(ServerCall<ReqT, RespT> call, Metadata headers,
            ServerCallHandler<ReqT, RespT> next) {
        var identity = peerIdentity(call.getAttributes().get(Grpc.TRANSPORT_ATTR_SSL_SESSION));
        if (identity == null) {
            return reject(call, GrpcErrors.failure(Status.UNAUTHENTICATED, "WORKLOAD_REQUIRED", "Verified workload certificate required"));
        }
        if (!isAllowed(identity, call.getMethodDescriptor().getFullMethodName())) {
            return reject(call, GrpcErrors.failure(Status.PERMISSION_DENIED, "WORKLOAD_ACCESS_DENIED", "Workload cannot invoke this method"));
        }
        return Contexts.interceptCall(Context.current().withValue(CALLER, identity), call, headers, next);
    }

    /** Deny by default: a method absent from the map, including any added later, is callable by no one. */
    boolean isAllowed(WorkloadIdentity caller, String method) {
        return allowedByMethod.getOrDefault(method, Set.of()).contains(caller);
    }

    private static <ReqT, RespT> ServerCall.Listener<ReqT> reject(ServerCall<ReqT, RespT> call, StatusRuntimeException error) {
        call.close(error.getStatus(), error.getTrailers());
        return new ServerCall.Listener<>() { };
    }

    static WorkloadIdentity peerIdentity(SSLSession session) {
        if (session == null) return null;
        try {
            var chain = session.getPeerCertificates();
            if (chain.length == 0 || !(chain[0] instanceof X509Certificate certificate)) return null;
            certificate.checkValidity();
            var sans = certificate.getSubjectAlternativeNames();
            if (sans == null) return null;
            Set<String> identities = new HashSet<>();
            for (var san : sans) {
                if (san.size() == 2 && Integer.valueOf(6).equals(san.getFirst()) && san.get(1) instanceof String uri
                        && uri.startsWith("spiffe://")) {
                    identities.add(uri);
                }
            }
            // Reject ambiguous workload certificates rather than choose a principal.
            return identities.size() == 1 ? new WorkloadIdentity(identities.iterator().next()) : null;
        } catch (Exception ex) {
            return null;
        }
    }
}
