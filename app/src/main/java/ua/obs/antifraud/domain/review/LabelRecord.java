package ua.obs.antifraud.domain.review;

import java.time.Instant;
import java.util.UUID;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.block.Actor;
import ua.obs.antifraud.domain.block.CaseReference;

/** One analyst label on an authentication or payment decision. Labels are appended, never edited; the latest wins. */
public record LabelRecord(LabelledKind kind, UUID assessmentId, AssessmentLabel label, Actor actor, CaseReference caseReference, Instant at) {
    public enum LabelledKind { AUTHENTICATION, PAYMENT }

    public LabelRecord {
        if (kind == null || assessmentId == null || label == null || actor == null || caseReference == null || at == null) {
            throw new InvalidValue("label");
        }
    }
}
