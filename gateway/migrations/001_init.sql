-- ProofLock Gate v4.1 — HA Postgres Schema (WAL + Fencing + 90-day Dedup + Single-Use Nonces)

CREATE TABLE IF NOT EXISTS tenant_vaults (
    tenant_id           TEXT NOT NULL,
    domain_id           SMALLINT NOT NULL CHECK (domain_id BETWEEN 1 AND 5),
    vault_id            BIGINT NOT NULL UNIQUE,
    daily_cap_minor     BIGINT NOT NULL CHECK (daily_cap_minor > 0),
    pending_cap_minor   BIGINT NOT NULL CHECK (pending_cap_minor > 0),
    max_per_tx_minor    BIGINT NOT NULL CHECK (max_per_tx_minor > 0),
    ops_cap             INT NOT NULL CHECK (ops_cap > 0),
    rollout_mode        TEXT NOT NULL CHECK (rollout_mode IN ('shadow', 'cosign', 'enforce')),
    leader_id           TEXT,
    fencing_token       BIGINT NOT NULL DEFAULT 1,
    lease_expires_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, domain_id)
);

-- Durable CRC-chained HA WAL (eliminates local pod disk split-brain)
CREATE TABLE IF NOT EXISTS wal_frames (
    tenant_id           TEXT NOT NULL,
    domain_id           SMALLINT NOT NULL,
    wal_seq             BIGINT NOT NULL,
    fencing_token       BIGINT NOT NULL,
    event_type          TEXT NOT NULL,
    intent_hash         BIGINT NOT NULL DEFAULT 0,
    remaining_minor     BIGINT NOT NULL,
    escrowed_minor      BIGINT NOT NULL,
    quarantined_minor   BIGINT NOT NULL,
    settled_minor       BIGINT NOT NULL,
    daily_cap_minor     BIGINT NOT NULL,
    epoch               BIGINT NOT NULL,
    ops_remaining       INT NOT NULL,
    db_ts               BIGINT NOT NULL,
    prev_sha256         BYTEA NOT NULL,
    frame_sha256        BYTEA NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, domain_id, wal_seq)
);

-- Authoritative 90-day settled-intent dedup + active slot source-of-truth for WAL recovery
CREATE TABLE IF NOT EXISTS intent_ledger (
    tenant_id           TEXT NOT NULL,
    domain_id           SMALLINT NOT NULL,
    intent_hash         BIGINT NOT NULL,
    intent_id           TEXT NOT NULL,
    customer_hash       BIGINT NOT NULL,
    customer_id         TEXT NOT NULL,
    amount_minor        BIGINT NOT NULL CHECK (amount_minor > 0),
    status              TEXT NOT NULL CHECK (status IN ('ESCROWED', 'QUARANTINED', 'SETTLED', 'ABORTED')),
    wal_seq             BIGINT NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, domain_id, intent_hash)
);

CREATE INDEX IF NOT EXISTS idx_intent_active
    ON intent_ledger (tenant_id, domain_id, status)
    WHERE status IN ('ESCROWED', 'QUARANTINED');

-- Single-use CosignProof nonce burn table (stops Slack approval replay after 4xx abort)
CREATE TABLE IF NOT EXISTS used_cosign_nonces (
    tenant_id           TEXT NOT NULL,
    cosign_nonce        BIGINT NOT NULL,
    intent_hash         BIGINT NOT NULL,
    burned_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, cosign_nonce)
);

-- Zero-Trust authoritative customer risk features (never trusted from LLM payloads)
CREATE TABLE IF NOT EXISTS customer_risk_stats (
    tenant_id               TEXT NOT NULL,
    customer_id             TEXT NOT NULL,
    account_age_days        INT NOT NULL DEFAULT 0,
    refunds_30d             INT NOT NULL DEFAULT 0,
    chargeback_ratio        DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    hourly_ops_used         INT NOT NULL DEFAULT 0,
    secs_since_last_refund  INT NOT NULL DEFAULT 3600,
    order_age_hours         INT NOT NULL DEFAULT 24,
    shared_ip_accounts      INT NOT NULL DEFAULT 1,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, customer_id)
);

-- Seed default SneakKart demo tenant
INSERT INTO tenant_vaults (tenant_id, domain_id, vault_id, daily_cap_minor, pending_cap_minor, max_per_tx_minor, ops_cap, rollout_mode)
VALUES ('sneakkart', 1, 1001, 100000, 100000, 15000, 8, 'cosign')
ON CONFLICT DO NOTHING;
