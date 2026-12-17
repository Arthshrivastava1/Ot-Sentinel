CREATE TABLE IF NOT EXISTS sensor_readings (
    id UUID PRIMARY KEY,
    source_id TEXT,
    occurred_at TIMESTAMPTZ NOT NULL,
    temperature DOUBLE PRECISION NOT NULL,
    pressure DOUBLE PRECISION NOT NULL,
    motor_status TEXT NOT NULL,
    alert TEXT NOT NULL DEFAULT 'NORMAL',
    collector_id TEXT,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source_id)
);

CREATE TABLE IF NOT EXISTS security_events (
    id UUID PRIMARY KEY,
    external_event_id TEXT UNIQUE,
    occurred_at TIMESTAMPTZ NOT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL,
    source TEXT NOT NULL,
    sensor_value DOUBLE PRECISION,
    threshold_value DOUBLE PRECISION,
    deviation DOUBLE PRECISION
);

CREATE TABLE IF NOT EXISTS incidents (
    id UUID PRIMARY KEY,
    source_sqlite_id TEXT UNIQUE,
    event_key TEXT UNIQUE,
    created_at TIMESTAMPTZ NOT NULL,
    last_updated TIMESTAMPTZ NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Open',
    assigned_to TEXT NOT NULL DEFAULT 'Unassigned',
    investigation_notes TEXT NOT NULL DEFAULT '',
    event_count INTEGER NOT NULL DEFAULT 1,
    correlated_events TEXT NOT NULL DEFAULT '',
    mitre_tactic TEXT NOT NULL DEFAULT 'Unknown',
    mitre_technique TEXT NOT NULL DEFAULT 'No technique inferred',
    priority_score INTEGER NOT NULL DEFAULT 0,
    priority TEXT NOT NULL DEFAULT 'P4 - Low',
    risk_explanation TEXT NOT NULL DEFAULT '',
    original_event_ids TEXT NOT NULL DEFAULT '',
    correlation_evidence TEXT NOT NULL DEFAULT '',
    false_positive_reason TEXT NOT NULL DEFAULT '',
    false_positive_analyst TEXT NOT NULL DEFAULT '',
    false_positive_reviewed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS incident_evidence (
    id UUID PRIMARY KEY,
    source_sqlite_id TEXT UNIQUE,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    evidence_type TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'OT-SENTINEL',
    occurred_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id UUID PRIMARY KEY,
    source_sqlite_id TEXT UNIQUE,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    occurred_at TIMESTAMPTZ NOT NULL,
    action TEXT NOT NULL,
    old_value TEXT NOT NULL DEFAULT '',
    new_value TEXT NOT NULL DEFAULT '',
    analyst TEXT NOT NULL DEFAULT 'System',
    details TEXT NOT NULL DEFAULT '',
    previous_hash TEXT NOT NULL DEFAULT '',
    record_hash TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS collector_replay (
    collector_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (collector_id, nonce)
);

CREATE INDEX IF NOT EXISTS idx_sensor_readings_occurred ON sensor_readings(occurred_at);
CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents(created_at);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_audit_incident ON audit_log(incident_id, occurred_at);
