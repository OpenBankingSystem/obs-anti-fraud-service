package ua.obs.antifraud.interfaces.grpc;

import java.time.Instant;
import ua.obs.antifraud.api.v1.ListPaymentReviewsRequest;
import ua.obs.antifraud.api.v1.ListPaymentReviewsResponse;
import ua.obs.antifraud.api.v1.PaymentReview;
import ua.obs.antifraud.api.v1.ReviewStatus;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.payment.PaymentAssessment;
import ua.obs.antifraud.domain.payment.PaymentAssessmentId;
import ua.obs.antifraud.domain.payment.ReviewPage;
import ua.obs.antifraud.domain.payment.ReviewQuery;
import ua.obs.antifraud.domain.review.AssessmentLabel;
import ua.obs.antifraud.domain.review.ReviewOutcome;

/** Wire mapping for the analyst review queue. Analysts see every enforced signal; the payment service never does. */
final class ReviewMessages {
    private ReviewMessages() { }

    static ReviewQuery toQuery(ListPaymentReviewsRequest request) {
        int size = request.getPageSize() == 0 ? ReviewQuery.DEFAULT_PAGE_SIZE : request.getPageSize();
        var after = request.getPageToken().isEmpty() ? null : PaymentAssessmentId.parse(request.getPageToken());
        return new ReviewQuery(request.getIncludeClosed(), size, after);
    }

    static ReviewOutcome outcome(ua.obs.antifraud.api.v1.ReviewOutcome outcome) {
        return switch (outcome) {
            case REVIEW_OUTCOME_RELEASE -> ReviewOutcome.RELEASE;
            case REVIEW_OUTCOME_REJECT -> ReviewOutcome.REJECT;
            case REVIEW_OUTCOME_UNSPECIFIED, UNRECOGNIZED -> throw new InvalidValue("review outcome");
        };
    }

    static AssessmentLabel label(ua.obs.antifraud.api.v1.AssessmentLabel label) {
        return switch (label) {
            case ASSESSMENT_LABEL_LEGITIMATE -> AssessmentLabel.LEGITIMATE;
            case ASSESSMENT_LABEL_SUSPECTED_FRAUD -> AssessmentLabel.SUSPECTED_FRAUD;
            case ASSESSMENT_LABEL_CONFIRMED_FRAUD -> AssessmentLabel.CONFIRMED_FRAUD;
            case ASSESSMENT_LABEL_UNSPECIFIED, UNRECOGNIZED -> throw new InvalidValue("label");
        };
    }

    static ListPaymentReviewsResponse toResponse(ReviewPage page, Instant now) {
        var response = ListPaymentReviewsResponse.newBuilder();
        page.assessments().forEach(assessment -> response.addReviews(toMessage(assessment, now)));
        page.next().ifPresent(next -> response.setNextPageToken(next.toString()));
        return response.build();
    }

    static PaymentReview toMessage(PaymentAssessment assessment, Instant now) {
        var review = PaymentReview.newBuilder().setAssessmentId(assessment.id().toString()).setClientId(assessment.client().toString())
                .setUserId(assessment.submitter().toString()).setPaymentId(assessment.payment().toString())
                .setPaymentRevision(assessment.revision()).setAmountMinor(assessment.amount().amountMinor())
                .setCurrency(assessment.amount().currency()).setPaymentType(assessment.paymentType())
                .setNewBeneficiary(assessment.beneficiaryNew()).setAssessedAt(ProtoTime.timestamp(assessment.assessedAt()))
                .setStatus(switch (assessment.statusAt(now)) {
                    case PENDING_REVIEW -> ReviewStatus.REVIEW_STATUS_PENDING;
                    case RELEASED -> ReviewStatus.REVIEW_STATUS_RELEASED;
                    case REJECTED, CLEARED -> ReviewStatus.REVIEW_STATUS_REJECTED;
                    case EXPIRED -> ReviewStatus.REVIEW_STATUS_EXPIRED;
                });
        assessment.verdict().signals().forEach(signal -> review.addSignals(signal.code() + ":" + signal.outcome()));
        assessment.beneficiaryAccount().ifPresent(account -> review.setBeneficiaryAccount(BlockMessages.hint(account)));
        assessment.beneficiaryTaxId().ifPresent(taxId -> review.setBeneficiaryTaxId(BlockMessages.hint(taxId)));
        assessment.reviewDeadline().ifPresent(deadline -> review.setReviewDeadline(ProtoTime.timestamp(deadline)));
        assessment.resolution().ifPresent(resolution -> review
                .setOutcome(resolution.outcome() == ReviewOutcome.RELEASE ? ua.obs.antifraud.api.v1.ReviewOutcome.REVIEW_OUTCOME_RELEASE
                        : ua.obs.antifraud.api.v1.ReviewOutcome.REVIEW_OUTCOME_REJECT)
                .setLabel(switch (resolution.label()) {
                    case LEGITIMATE -> ua.obs.antifraud.api.v1.AssessmentLabel.ASSESSMENT_LABEL_LEGITIMATE;
                    case SUSPECTED_FRAUD -> ua.obs.antifraud.api.v1.AssessmentLabel.ASSESSMENT_LABEL_SUSPECTED_FRAUD;
                    case CONFIRMED_FRAUD -> ua.obs.antifraud.api.v1.AssessmentLabel.ASSESSMENT_LABEL_CONFIRMED_FRAUD;
                })
                .setResolvedByEmployeeId(resolution.actor().employee().toString()).setResolvedAt(ProtoTime.timestamp(resolution.at()))
                .setCaseReference(resolution.caseReference().value()));
        return review.build();
    }
}
