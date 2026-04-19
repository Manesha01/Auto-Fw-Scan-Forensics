CREATE TABLE IF NOT EXISTS baseline (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    device_model    TEXT    NOT NULL,
    component_name  TEXT    NOT NULL,
    expected_sha256 TEXT    NOT NULL CHECK(length(expected_sha256) = 64),
    expected_size   INTEGER,
    version         TEXT,
    timestamp       DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(device_model, component_name)
);

CREATE INDEX IF NOT EXISTS idx_model_component ON baseline(device_model, component_name);
