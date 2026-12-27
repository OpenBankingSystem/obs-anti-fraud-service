package ua.obs.antifraud.audit;
import java.util.UUID;
import org.springframework.stereotype.Component;
import ua.obs.antifraud.domain.block.Actor;
@Component
public class FraudAudit {
    private final AuditTrail trail;
    public FraudAudit(AuditTrail trail) { this.trail = trail; }
    public AuditContext actor(Actor actor) { return AuditContext.employee(actor.employee().value(), null); }
    public void success(AuditContext context, String action, String operation, String resource, UUID id) {
        trail.success(context, action, operation, resource, id.toString(), null);
    }
    public void outcome(AuditContext context, String action, String operation, String resource, UUID id, String outcome, String reason) {
        trail.outcome(context, action, operation, resource, id.toString(), null, outcome, reason);
    }
    public void failure(AuditContext context, String action, String operation, String resource, String id, String code, boolean denied) {
        trail.failure(context, action, operation, resource, id, code, denied);
    }
}
