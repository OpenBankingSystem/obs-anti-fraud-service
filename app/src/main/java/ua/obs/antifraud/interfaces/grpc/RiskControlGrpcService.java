package ua.obs.antifraud.interfaces.grpc;

import io.grpc.stub.StreamObserver;
import java.time.Clock;
import java.util.function.Function;
import org.springframework.stereotype.Service;
import ua.obs.antifraud.api.v1.LabelAuthenticationDecisionRequest;
import ua.obs.antifraud.api.v1.LabelAuthenticationDecisionResponse;
import ua.obs.antifraud.api.v1.LiftBlockRequest;
import ua.obs.antifraud.api.v1.ListBlocksRequest;
import ua.obs.antifraud.api.v1.ListBlocksResponse;
import ua.obs.antifraud.api.v1.ListPaymentReviewsRequest;
import ua.obs.antifraud.api.v1.ListPaymentReviewsResponse;
import ua.obs.antifraud.api.v1.PaymentReview;
import ua.obs.antifraud.api.v1.PlaceBlockRequest;
import ua.obs.antifraud.api.v1.ResolvePaymentReviewRequest;
import ua.obs.antifraud.api.v1.RiskBlock;
import ua.obs.antifraud.api.v1.RiskControlServiceGrpc;
import ua.obs.antifraud.application.ManageBlocks;
import ua.obs.antifraud.application.ReviewDecisions;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.assessment.DecisionId;
import ua.obs.antifraud.domain.block.BlockId;
import ua.obs.antifraud.domain.block.CaseReference;
import ua.obs.antifraud.domain.payment.PaymentAssessmentId;

@Service
class RiskControlGrpcService extends RiskControlServiceGrpc.RiskControlServiceImplBase {
    private final ManageBlocks manageBlocks;
    private final ReviewDecisions reviews;
    private final Clock clock;

    RiskControlGrpcService(ManageBlocks manageBlocks, ReviewDecisions reviews, Clock clock) {
        this.manageBlocks = manageBlocks;
        this.reviews = reviews;
        this.clock = clock;
    }

    @Override public void placeBlock(PlaceBlockRequest request, StreamObserver<RiskBlock> observer) {
        respond(observer, workload -> BlockMessages.toMessage(
                manageBlocks.place(BlockMessages.toPlacement(workload, request, manageBlocks::fingerprint)), clock.instant()));
    }

    @Override public void liftBlock(LiftBlockRequest request, StreamObserver<RiskBlock> observer) {
        respond(observer, workload -> {
            var actor = BlockMessages.actor(workload, request.getEmployeeId());
            var block = manageBlocks.lift(BlockId.parse(request.getBlockId()), actor, new CaseReference(request.getCaseReference()));
            return BlockMessages.toMessage(block, clock.instant());
        });
    }

    @Override public void listBlocks(ListBlocksRequest request, StreamObserver<ListBlocksResponse> observer) {
        respond(observer, workload -> {
            // Attribution is required for reads too, even though nothing is changed.
            BlockMessages.actor(workload, request.getEmployeeId());
            return BlockMessages.toResponse(manageBlocks.list(BlockMessages.toQuery(request, manageBlocks::fingerprint)), clock.instant());
        });
    }

    @Override public void listPaymentReviews(ListPaymentReviewsRequest request, StreamObserver<ListPaymentReviewsResponse> observer) {
        respond(observer, workload -> {
            BlockMessages.actor(workload, request.getEmployeeId());
            return ReviewMessages.toResponse(reviews.reviews(ReviewMessages.toQuery(request)), clock.instant());
        });
    }

    @Override public void resolvePaymentReview(ResolvePaymentReviewRequest request, StreamObserver<PaymentReview> observer) {
        respond(observer, workload -> ReviewMessages.toMessage(reviews.resolve(PaymentAssessmentId.parse(request.getAssessmentId()),
                BlockMessages.actor(workload, request.getEmployeeId()), ReviewMessages.outcome(request.getOutcome()),
                ReviewMessages.label(request.getLabel()), new CaseReference(request.getCaseReference())), clock.instant()));
    }

    @Override public void labelAuthenticationDecision(LabelAuthenticationDecisionRequest request,
            StreamObserver<LabelAuthenticationDecisionResponse> observer) {
        respond(observer, workload -> {
            reviews.labelAuthentication(DecisionId.parse(request.getDecisionId()), BlockMessages.actor(workload, request.getEmployeeId()),
                    ReviewMessages.label(request.getLabel()), new CaseReference(request.getCaseReference()));
            return LabelAuthenticationDecisionResponse.getDefaultInstance();
        });
    }

    private static <T> void respond(StreamObserver<T> observer, Function<WorkloadIdentity, T> operation) {
        Calls.respond(observer, operation);
    }
}
