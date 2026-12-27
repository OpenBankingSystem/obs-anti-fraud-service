package ua.obs.antifraud.interfaces.grpc;

import com.google.protobuf.Any;
import com.google.rpc.ErrorInfo;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.protobuf.StatusProto;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.transaction.TransactionException;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.assessment.AssessmentRejected;
import ua.obs.antifraud.domain.block.BlockRejected;
import ua.obs.antifraud.domain.outcome.OutcomeRejected;
import ua.obs.antifraud.domain.payment.PaymentRiskRejected;
import ua.obs.antifraud.domain.review.ReviewRejected;
import ua.obs.antifraud.domain.security.SecurityEventRejected;

/** Stable gRPC statuses with ErrorInfo reasons. Request signals, rules and SQL details never leave the service. */
final class GrpcErrors {
    private static final Logger log = LoggerFactory.getLogger(GrpcErrors.class);

    private GrpcErrors() { }

    static StatusRuntimeException failure(Status status, String reason, String message) {
        var details = ErrorInfo.newBuilder().setDomain("obs.antifraud.v1").setReason(reason).build();
        return StatusProto.toStatusRuntimeException(com.google.rpc.Status.newBuilder()
                .setCode(status.getCode().value()).setMessage(message).addDetails(Any.pack(details)).build());
    }

    static StatusRuntimeException translate(RuntimeException error) {
        return switch (error) {
            case StatusRuntimeException status -> status;
            case InvalidValue _, AssessmentRejected.StaleAttempt _ -> failure(Status.INVALID_ARGUMENT, "INVALID_REQUEST", "INVALID_REQUEST");
            case AssessmentRejected.IdempotencyConflict rejected -> failure(Status.ALREADY_EXISTS, rejected.code(), rejected.getMessage());
            case AssessmentRejected.AttemptAlreadyAssessed rejected -> failure(Status.ALREADY_EXISTS, rejected.code(), rejected.getMessage());
            case AssessmentRejected.DecisionExpired rejected -> failure(Status.FAILED_PRECONDITION, rejected.code(), rejected.getMessage());
            case BlockRejected.IdempotencyConflict rejected -> failure(Status.ALREADY_EXISTS, rejected.code(), rejected.getMessage());
            case BlockRejected.NotFound rejected -> failure(Status.NOT_FOUND, rejected.code(), rejected.getMessage());
            case OutcomeRejected.IdempotencyConflict rejected -> failure(Status.ALREADY_EXISTS, rejected.code(), rejected.getMessage());
            case OutcomeRejected.UnknownDecision rejected -> failure(Status.NOT_FOUND, rejected.code(), rejected.getMessage());
            case OutcomeRejected.ImplausibleTime _ -> failure(Status.INVALID_ARGUMENT, "INVALID_REQUEST", "INVALID_REQUEST");
            case SecurityEventRejected.IdempotencyConflict rejected -> failure(Status.ALREADY_EXISTS, rejected.code(), rejected.getMessage());
            case PaymentRiskRejected.IdempotencyConflict rejected -> failure(Status.ALREADY_EXISTS, rejected.code(), rejected.getMessage());
            case PaymentRiskRejected.RevisionAlreadyAssessed rejected -> failure(Status.ALREADY_EXISTS, rejected.code(), rejected.getMessage());
            case PaymentRiskRejected.StaleInstruction _ -> failure(Status.INVALID_ARGUMENT, "INVALID_REQUEST", "INVALID_REQUEST");
            case PaymentRiskRejected.NotFound rejected -> failure(Status.NOT_FOUND, rejected.code(), rejected.getMessage());
            case ReviewRejected.NotFound rejected -> failure(Status.NOT_FOUND, rejected.code(), rejected.getMessage());
            case ReviewRejected.NotPending rejected -> failure(Status.FAILED_PRECONDITION, rejected.code(), rejected.getMessage());
            case DataAccessException _, TransactionException _ -> {
                // Class names only: driver messages can quote request values.
                log.warn("Risk store unavailable: {}", error.getClass().getName());
                yield failure(Status.UNAVAILABLE, "RISK_STORE_UNAVAILABLE", "Risk assessment temporarily unavailable");
            }
            default -> {
                log.error("Risk assessment failed: {}", error.getClass().getName());
                yield failure(Status.INTERNAL, "RISK_ASSESSMENT_FAILED", "Risk assessment failed");
            }
        };
    }
}
