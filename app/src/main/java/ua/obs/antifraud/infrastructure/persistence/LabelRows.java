package ua.obs.antifraud.infrastructure.persistence;

import java.time.Instant;
import java.util.UUID;
import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;
import org.springframework.data.repository.CrudRepository;

/** Spring Data JDBC repository of {@code anti_fraud.assessment_labels}. */
interface LabelRows extends CrudRepository<LabelRows.Row, Long> {
    @Table(schema = "anti_fraud", value = "assessment_labels")
    record Row(@Id Long labelId, String assessmentKind, UUID assessmentId, String label, String labelledByWorkload,
            UUID labelledByEmployee, String caseReference, Instant labelledAt) { }
}
