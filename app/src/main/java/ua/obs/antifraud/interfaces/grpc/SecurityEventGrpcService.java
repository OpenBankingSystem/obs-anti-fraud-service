package ua.obs.antifraud.interfaces.grpc;

import io.grpc.stub.StreamObserver;
import org.springframework.stereotype.Service;
import ua.obs.antifraud.api.v1.RecordSecurityEventRequest;
import ua.obs.antifraud.api.v1.RecordSecurityEventResponse;
import ua.obs.antifraud.api.v1.SecurityEventServiceGrpc;
import ua.obs.antifraud.application.RecordSecurityEvent;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.Uuid7;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.counterparty.CounterpartyIdentifier;
import ua.obs.antifraud.domain.counterparty.IdentifierKind;
import ua.obs.antifraud.domain.security.SecurityEventReport;
import ua.obs.antifraud.domain.security.SecurityEventType;

@Service
class SecurityEventGrpcService extends SecurityEventServiceGrpc.SecurityEventServiceImplBase {
    private final RecordSecurityEvent recordSecurityEvent;

    SecurityEventGrpcService(RecordSecurityEvent recordSecurityEvent) {
        this.recordSecurityEvent = recordSecurityEvent;
    }

    @Override public void recordSecurityEvent(RecordSecurityEventRequest request, StreamObserver<RecordSecurityEventResponse> observer) {
        Calls.respond(observer, source -> {
            if (!request.hasOccurredAt()) throw new InvalidValue("security event time");
            var type = switch (request.getType()) {
                case SECURITY_EVENT_TYPE_CREDENTIAL_SET -> SecurityEventType.CREDENTIAL_SET;
                case SECURITY_EVENT_TYPE_SECOND_FACTOR_ENROLLED -> SecurityEventType.SECOND_FACTOR_ENROLLED;
                case SECURITY_EVENT_TYPE_CONTACT_CHANGED -> SecurityEventType.CONTACT_CHANGED;
                case SECURITY_EVENT_TYPE_IDENTITY_UNBLOCKED -> SecurityEventType.IDENTITY_UNBLOCKED;
                case SECURITY_EVENT_TYPE_IDENTITY_BLOCKED -> SecurityEventType.IDENTITY_BLOCKED;
                case SECURITY_EVENT_TYPE_UNSPECIFIED, UNRECOGNIZED -> throw new InvalidValue("security event type");
            };
            var phone = request.getNewPhone().isEmpty() ? null : CounterpartyIdentifier.parse(IdentifierKind.PHONE, request.getNewPhone(), false);
            var receipt = recordSecurityEvent.record(new SecurityEventReport(source, Uuid7.parse(request.getEventId(), "security event"),
                    UserId.parse(request.getUserId()), type, ProtoTime.instant(request.getOccurredAt()), phone));
            var response = RecordSecurityEventResponse.newBuilder();
            receipt.protectionBlock().ifPresent(block -> response.setProtectionBlockId(block.toString()));
            return response.build();
        });
    }
}
