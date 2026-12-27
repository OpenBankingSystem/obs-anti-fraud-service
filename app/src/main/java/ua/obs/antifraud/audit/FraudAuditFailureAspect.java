package ua.obs.antifraud.audit;
import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.aspectj.lang.reflect.MethodSignature;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.review.ReviewRejected;
import ua.obs.antifraud.domain.assessment.*;
import ua.obs.antifraud.domain.block.*;
import ua.obs.antifraud.domain.outcome.*;
import ua.obs.antifraud.domain.payment.*;
import ua.obs.antifraud.domain.security.*;
@Aspect @Component @Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class FraudAuditFailureAspect {
    private final FraudAudit audit;
    public FraudAuditFailureAspect(FraudAudit audit) { this.audit = audit; }
    @Around("execution(public * ua.obs.antifraud.application.ManageBlocks.place(..)) || execution(public * ua.obs.antifraud.application.ManageBlocks.lift(..)) || execution(public * ua.obs.antifraud.application.ReviewDecisions.resolve(..)) || execution(public * ua.obs.antifraud.application.ReviewDecisions.labelAuthentication(..)) || execution(public * ua.obs.antifraud.application.AssessAuthenticationRisk.assess(..)) || execution(public * ua.obs.antifraud.application.AssessPaymentRisk.assess(..)) || execution(public * ua.obs.antifraud.application.ReportAuthenticationOutcome.report(..)) || execution(public * ua.obs.antifraud.application.RecordSecurityEvent.record(..))")
    public Object record(ProceedingJoinPoint call) throws Throwable {
        String method = ((MethodSignature) call.getSignature()).getMethod().getName(); Object[] args = call.getArgs();
        AuditContext context; String action; String resource; String id = null; String operation = "CREATE";
        if (args[0] instanceof BlockPlacement placement) { context = audit.actor(placement.placedBy()); action = "FRAUD_BLOCK_PLACED"; resource = "FRAUD_BLOCK"; }
        else if (args[0] instanceof BlockId block) { context = audit.actor((Actor) args[1]); action = "FRAUD_BLOCK_LIFTED"; resource = "FRAUD_BLOCK"; id = block.value().toString(); operation = "UPDATE"; }
        else if (args[0] instanceof PaymentAssessmentId assessment) { context = audit.actor((Actor) args[1]); action = "FRAUD_PAYMENT_REVIEW_RESOLVED"; resource = "PAYMENT_RISK_ASSESSMENT"; id = assessment.value().toString(); operation = "UPDATE"; }
        else if (args[0] instanceof DecisionId decision) { context = audit.actor((Actor) args[1]); action = "FRAUD_AUTHENTICATION_DECISION_LABELLED"; resource = "AUTHENTICATION_RISK_ASSESSMENT"; id = decision.value().toString(); operation = "UPDATE"; }
        else if (args[0] instanceof AssessmentRequest request) { context = AuditContext.workload(request.caller().uri()); action = "AUTHENTICATION_RISK_ASSESSED"; resource = "AUTHENTICATION_RISK_ASSESSMENT"; }
        else if (args[0] instanceof PaymentAssessmentRequest request) { context = AuditContext.workload(request.caller().uri()).withClient(request.instruction().client().value()); action = "PAYMENT_RISK_ASSESSED"; resource = "PAYMENT_RISK_ASSESSMENT"; }
        else if (args[0] instanceof OutcomeReport report) { context = AuditContext.workload(report.caller().uri()); action = "AUTHENTICATION_OUTCOME_RECORDED"; resource = "AUTHENTICATION_OUTCOME"; }
        else { var report = (SecurityEventReport) args[0]; context = AuditContext.workload(report.source().uri()); action = "SECURITY_EVENT_RECORDED"; resource = "SECURITY_EVENT"; id = report.eventId().toString(); }
        var probe = AuditFailureState.openProbe();
        try { return call.proceed(); }
        catch (Throwable failure) {
            if (probe.committed()) throw failure;
            if (failure instanceof org.springframework.transaction.TransactionSystemException || failure instanceof org.springframework.transaction.HeuristicCompletionException) { AuditFailureState.markRecorded(); throw failure; }
            String code = failure instanceof AssessmentRejected problem ? problem.code()
                    : failure instanceof BlockRejected problem ? problem.code() : failure instanceof ReviewRejected problem ? problem.code()
                    : failure instanceof PaymentRiskRejected problem ? problem.code() : failure instanceof OutcomeRejected problem ? problem.code()
                    : failure instanceof SecurityEventRejected problem ? problem.code() : failure instanceof InvalidValue ? "INVALID_REQUEST" : "FRAUD_OPERATION_FAILED";
            boolean denied = failure instanceof AssessmentRejected || failure instanceof BlockRejected || failure instanceof ReviewRejected
                    || failure instanceof PaymentRiskRejected || failure instanceof OutcomeRejected || failure instanceof SecurityEventRejected || failure instanceof InvalidValue;
            audit.failure(context, action, operation, resource, id, code, denied); throw failure;
        } finally { probe.close(); }
    }
}
