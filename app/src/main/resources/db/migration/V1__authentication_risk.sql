CREATE SCHEMA IF NOT EXISTS anti_fraud;

CREATE TABLE anti_fraud.authentication_assessments (
    decision_id uuid PRIMARY KEY,
    caller varchar(512) NOT NULL,
    idempotency_key varchar(128) NOT NULL,
    payload_hash bytea NOT NULL,
    user_id uuid NOT NULL,
    authentication_attempt_id uuid NOT NULL,
    client_ip inet NOT NULL,
    received_at timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    decision varchar(16) NOT NULL CHECK (decision IN ('ALLOW', 'DENY', 'STEP_UP')),
    reason_code varchar(64) NOT NULL,
    response bytea NOT NULL,
    UNIQUE (caller, idempotency_key),
    UNIQUE (caller, authentication_attempt_id),
    CHECK (octet_length(payload_hash) = 32),
    CHECK (valid_until > received_at)
);
CREATE INDEX assessments_user_window_idx ON anti_fraud.authentication_assessments (user_id, received_at DESC);
CREATE INDEX assessments_ip_window_idx ON anti_fraud.authentication_assessments (client_ip, received_at DESC);
CREATE INDEX assessments_retention_idx ON anti_fraud.authentication_assessments (received_at);
