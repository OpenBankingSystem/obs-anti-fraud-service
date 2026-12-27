-- Blocks gain a third subject, counterparty identifiers known only by keyed fingerprint (watchlists), and a
-- second origin: protection policies of this service, which operators review and lift like any other block.
ALTER TABLE anti_fraud.risk_blocks
    ALTER COLUMN placed_by_workload DROP NOT NULL,
    ALTER COLUMN placed_by_employee DROP NOT NULL,
    ADD COLUMN placed_by_policy varchar(32)
        CHECK (placed_by_policy IN ('SECOND_FACTOR_FAILURES', 'CONFIRMED_FRAUD', 'WATCHLISTED_CONTACT')),
    ADD COLUMN identifier_kind varchar(16) CHECK (identifier_kind IN ('ACCOUNT', 'TAX_ID', 'PHONE', 'CARD')),
    ADD COLUMN identifier_fingerprint bytea CHECK (octet_length(identifier_fingerprint) = 32),
    ADD COLUMN identifier_hint varchar(32),
    DROP CONSTRAINT risk_blocks_one_subject,
    ADD CONSTRAINT risk_blocks_one_subject CHECK (num_nonnulls(user_id, network, identifier_fingerprint) = 1),
    ADD CONSTRAINT risk_blocks_complete_identifier CHECK (
        (identifier_fingerprint IS NULL) = (identifier_kind IS NULL) AND (identifier_fingerprint IS NULL) = (identifier_hint IS NULL)),
    ADD CONSTRAINT risk_blocks_one_origin CHECK (
        (placed_by_policy IS NULL) = (placed_by_workload IS NOT NULL) AND (placed_by_workload IS NULL) = (placed_by_employee IS NULL));
CREATE UNIQUE INDEX risk_blocks_policy_key ON anti_fraud.risk_blocks (placed_by_policy, idempotency_key) WHERE placed_by_policy IS NOT NULL;
CREATE INDEX risk_blocks_active_identifier_idx ON anti_fraud.risk_blocks (identifier_fingerprint)
    WHERE identifier_fingerprint IS NOT NULL AND lifted_at IS NULL;

-- What followed each authentication decision, reported by the caller through its outbox.
CREATE TABLE anti_fraud.authentication_outcomes (
    outcome_id uuid PRIMARY KEY,
    caller varchar(512) NOT NULL,
    idempotency_key varchar(128) NOT NULL,
    payload_hash bytea NOT NULL CHECK (octet_length(payload_hash) = 32),
    -- An outcome means nothing without its decision: purging old decisions purges their outcomes too.
    decision_id uuid NOT NULL REFERENCES anti_fraud.authentication_assessments (decision_id) ON DELETE CASCADE,
    user_id uuid NOT NULL,
    authentication_attempt_id uuid NOT NULL,
    outcome varchar(32) NOT NULL CHECK (outcome IN ('SECOND_FACTOR_VERIFIED', 'SECOND_FACTOR_REJECTED', 'SECOND_FACTOR_EXHAUSTED')),
    occurred_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    protection_block_id uuid REFERENCES anti_fraud.risk_blocks (block_id) ON DELETE SET NULL,
    UNIQUE (caller, idempotency_key)
);
CREATE INDEX authentication_outcomes_user_idx ON anti_fraud.authentication_outcomes (user_id, occurred_at DESC);

-- Changes to how customers authenticate or are reached. A new phone is kept only as a keyed fingerprint.
CREATE TABLE anti_fraud.security_events (
    source varchar(512) NOT NULL,
    event_id uuid NOT NULL,
    payload_hash bytea NOT NULL CHECK (octet_length(payload_hash) = 32),
    user_id uuid NOT NULL,
    event_type varchar(32) NOT NULL
        CHECK (event_type IN ('CREDENTIAL_SET', 'SECOND_FACTOR_ENROLLED', 'CONTACT_CHANGED', 'IDENTITY_UNBLOCKED', 'IDENTITY_BLOCKED')),
    sensitive boolean NOT NULL,
    occurred_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    new_phone_fingerprint bytea CHECK (octet_length(new_phone_fingerprint) = 32),
    new_phone_hint varchar(32),
    protection_block_id uuid REFERENCES anti_fraud.risk_blocks (block_id) ON DELETE SET NULL,
    PRIMARY KEY (source, event_id),
    CHECK ((new_phone_fingerprint IS NULL) = (new_phone_hint IS NULL)),
    CHECK (new_phone_fingerprint IS NULL OR event_type = 'CONTACT_CHANGED')
);
CREATE INDEX security_events_sensitive_idx ON anti_fraud.security_events (user_id, occurred_at DESC) WHERE sensitive;

-- One decision per payment revision. Beneficiary identifiers are only fingerprints and hints. A HOLD carries a
-- review deadline and, once an analyst acts, its resolution; status is derived, never stored.
CREATE TABLE anti_fraud.payment_assessments (
    assessment_id uuid PRIMARY KEY,
    caller varchar(512) NOT NULL,
    idempotency_key varchar(128) NOT NULL,
    payload_hash bytea NOT NULL CHECK (octet_length(payload_hash) = 32),
    client_id uuid NOT NULL,
    submitter_id uuid NOT NULL,
    payment_id uuid NOT NULL,
    payment_revision bigint NOT NULL CHECK (payment_revision > 0),
    amount_minor bigint NOT NULL CHECK (amount_minor > 0),
    currency varchar(3) NOT NULL,
    payment_type varchar(32) NOT NULL,
    beneficiary_account_fingerprint bytea CHECK (octet_length(beneficiary_account_fingerprint) = 32),
    beneficiary_account_hint varchar(32),
    beneficiary_tax_id_fingerprint bytea CHECK (octet_length(beneficiary_tax_id_fingerprint) = 32),
    beneficiary_tax_id_hint varchar(32),
    beneficiary_new boolean NOT NULL,
    assessed_at timestamptz NOT NULL,
    decision varchar(16) NOT NULL CHECK (decision IN ('ALLOW', 'HOLD', 'DENY')),
    reason_code varchar(64) NOT NULL,
    signals varchar(64)[] NOT NULL,
    shadow_decision varchar(16) CHECK (shadow_decision IN ('ALLOW', 'HOLD', 'DENY')),
    shadow_signals varchar(64)[] NOT NULL,
    policy_revision varchar(64) NOT NULL,
    applied_blocks uuid[] NOT NULL,
    review_deadline timestamptz,
    review_outcome varchar(16) CHECK (review_outcome IN ('RELEASE', 'REJECT')),
    review_label varchar(32) CHECK (review_label IN ('LEGITIMATE', 'SUSPECTED_FRAUD', 'CONFIRMED_FRAUD')),
    reviewed_by_workload varchar(512),
    reviewed_by_employee uuid,
    review_case_reference varchar(128),
    reviewed_at timestamptz,
    UNIQUE (caller, idempotency_key),
    UNIQUE (caller, payment_id, payment_revision),
    CHECK ((beneficiary_account_fingerprint IS NULL) = (beneficiary_account_hint IS NULL)),
    CHECK ((beneficiary_tax_id_fingerprint IS NULL) = (beneficiary_tax_id_hint IS NULL)),
    CHECK ((decision = 'HOLD') = (review_deadline IS NOT NULL)),
    CHECK (review_deadline IS NULL OR review_deadline > assessed_at),
    CHECK (shadow_decision IS NOT NULL OR cardinality(shadow_signals) = 0),
    CHECK (review_outcome IS NULL OR decision = 'HOLD'),
    CHECK ((review_outcome IS NULL) = (review_label IS NULL) AND (review_outcome IS NULL) = (reviewed_by_workload IS NULL)
        AND (review_outcome IS NULL) = (reviewed_by_employee IS NULL) AND (review_outcome IS NULL) = (review_case_reference IS NULL)
        AND (review_outcome IS NULL) = (reviewed_at IS NULL)),
    CHECK (review_outcome IS DISTINCT FROM 'RELEASE' OR review_label = 'LEGITIMATE')
);
-- Payment history counts only payments that left: allowed, or released after review.
CREATE INDEX payment_assessments_client_history_idx ON anti_fraud.payment_assessments (client_id, currency, assessed_at DESC)
    WHERE decision = 'ALLOW' OR review_outcome = 'RELEASE';
CREATE INDEX payment_assessments_known_beneficiary_idx ON anti_fraud.payment_assessments (client_id, beneficiary_account_fingerprint, assessed_at DESC)
    WHERE decision = 'ALLOW' OR review_outcome = 'RELEASE';
CREATE INDEX payment_assessments_new_beneficiary_idx ON anti_fraud.payment_assessments (client_id, assessed_at DESC) WHERE beneficiary_new;
CREATE INDEX payment_assessments_review_queue_idx ON anti_fraud.payment_assessments (assessment_id) WHERE decision = 'HOLD';

-- Analyst conclusions about decisions, appended and never edited; the latest per decision wins.
CREATE TABLE anti_fraud.assessment_labels (
    label_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    assessment_kind varchar(16) NOT NULL CHECK (assessment_kind IN ('AUTHENTICATION', 'PAYMENT')),
    assessment_id uuid NOT NULL,
    label varchar(32) NOT NULL CHECK (label IN ('LEGITIMATE', 'SUSPECTED_FRAUD', 'CONFIRMED_FRAUD')),
    labelled_by_workload varchar(512) NOT NULL,
    labelled_by_employee uuid NOT NULL,
    case_reference varchar(128) NOT NULL,
    labelled_at timestamptz NOT NULL
);
CREATE INDEX assessment_labels_assessment_idx ON anti_fraud.assessment_labels (assessment_kind, assessment_id, labelled_at DESC);
