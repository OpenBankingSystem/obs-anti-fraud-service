package ua.obs.antifraud.interfaces.grpc;

import io.grpc.Status;
import io.grpc.stub.StreamObserver;
import java.util.function.Function;
import ua.obs.antifraud.domain.WorkloadIdentity;

/** Unary call plumbing: the verified caller in, one response or one translated error out. */
final class Calls {
    private Calls() { }

    static <T> void respond(StreamObserver<T> observer, Function<WorkloadIdentity, T> operation) {
        try {
            var caller = WorkloadAuthorizationInterceptor.CALLER.get();
            if (caller == null) throw GrpcErrors.failure(Status.UNAUTHENTICATED, "WORKLOAD_REQUIRED", "Verified workload required");
            observer.onNext(operation.apply(caller));
            observer.onCompleted();
        } catch (RuntimeException ex) {
            observer.onError(GrpcErrors.translate(ex));
        }
    }
}
