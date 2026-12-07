import { createPool } from './index.ts';

let schemaReadyPromise: Promise<void> | null = null;

const SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS roles (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL,
    permissions JSONB NOT NULL,
    created_at TIMESTAMP DEFAULT NOW() NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    uid TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL,
    display_name TEXT NOT NULL,
    role_id INTEGER NOT NULL REFERENCES roles(id),
    is_active BOOLEAN DEFAULT TRUE NOT NULL,
    last_login_at TIMESTAMP DEFAULT NOW(),
    created_at TIMESTAMP DEFAULT NOW() NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS security_alerts (
    id SERIAL PRIMARY KEY,
    alert_code TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    source TEXT NOT NULL,
    source_ip TEXT,
    target_host TEXT,
    affected_user TEXT,
    raw_payload TEXT NOT NULL,
    is_demo BOOLEAN DEFAULT FALSE NOT NULL,
    detected_at TIMESTAMP DEFAULT NOW() NOT NULL,
    created_at TIMESTAMP DEFAULT NOW() NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS incidents (
    id SERIAL PRIMARY KEY,
    incident_code TEXT NOT NULL UNIQUE,
    alert_id INTEGER REFERENCES security_alerts(id),
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    source TEXT NOT NULL,
    assigned_analyst TEXT DEFAULT 'Unassigned' NOT NULL,
    notes JSONB DEFAULT '[]'::jsonb NOT NULL,
    is_demo BOOLEAN DEFAULT FALSE NOT NULL,
    created_at TIMESTAMP DEFAULT NOW() NOT NULL,
    updated_at TIMESTAMP DEFAULT NOW() NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS security_events (
    id SERIAL PRIMARY KEY,
    event_code TEXT NOT NULL UNIQUE,
    incident_id INTEGER REFERENCES incidents(id),
    correlation_group TEXT,
    source TEXT NOT NULL,
    severity TEXT NOT NULL,
    src_ip TEXT,
    dst_ip TEXT,
    host TEXT,
    username TEXT,
    event_type TEXT NOT NULL,
    summary TEXT NOT NULL,
    raw_log TEXT NOT NULL,
    is_demo BOOLEAN DEFAULT FALSE NOT NULL,
    event_timestamp TIMESTAMP DEFAULT NOW() NOT NULL,
    created_at TIMESTAMP DEFAULT NOW() NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS investigation_sessions (
    id SERIAL PRIMARY KEY,
    session_code TEXT NOT NULL UNIQUE,
    incident_id INTEGER REFERENCES incidents(id),
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    initiated_by TEXT NOT NULL,
    risk_score INTEGER DEFAULT 0 NOT NULL,
    confidence_score INTEGER DEFAULT 0 NOT NULL,
    summary TEXT,
    recommendations JSONB DEFAULT '[]'::jsonb NOT NULL,
    error_message TEXT,
    created_at TIMESTAMP DEFAULT NOW() NOT NULL,
    completed_at TIMESTAMP
  )`,
  `CREATE TABLE IF NOT EXISTS investigation_evidence (
    id SERIAL PRIMARY KEY,
    session_id INTEGER NOT NULL REFERENCES investigation_sessions(id),
    step_number INTEGER NOT NULL,
    phase TEXT NOT NULL,
    tool_server TEXT,
    tool_name TEXT,
    tool_args JSONB,
    tool_result JSONB,
    reasoning TEXT,
    created_at TIMESTAMP DEFAULT NOW() NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS threat_indicators (
    id SERIAL PRIMARY KEY,
    indicator_value TEXT NOT NULL UNIQUE,
    indicator_type TEXT NOT NULL,
    incident_id INTEGER REFERENCES incidents(id),
    risk_level TEXT DEFAULT 'Unknown' NOT NULL,
    is_demo BOOLEAN DEFAULT FALSE NOT NULL,
    first_seen_at TIMESTAMP DEFAULT NOW() NOT NULL,
    last_seen_at TIMESTAMP DEFAULT NOW() NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS threat_intelligence_results (
    id SERIAL PRIMARY KEY,
    indicator_id INTEGER NOT NULL REFERENCES threat_indicators(id),
    provider TEXT NOT NULL,
    provider_status TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    abuse_score INTEGER,
    country TEXT,
    asn TEXT,
    reputation_summary TEXT NOT NULL,
    evidence JSONB NOT NULL,
    conclusion TEXT NOT NULL,
    is_demo BOOLEAN DEFAULT FALSE NOT NULL,
    looked_up_at TIMESTAMP DEFAULT NOW() NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS mitre_techniques (
    id SERIAL PRIMARY KEY,
    technique_id TEXT NOT NULL,
    technique_name TEXT NOT NULL,
    tactic TEXT NOT NULL,
    description TEXT NOT NULL,
    detection_recommendations TEXT NOT NULL,
    incident_id INTEGER REFERENCES incidents(id),
    supporting_evidence TEXT,
    confidence TEXT DEFAULT 'Medium' NOT NULL,
    is_catalog_seed BOOLEAN DEFAULT FALSE NOT NULL,
    created_at TIMESTAMP DEFAULT NOW() NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS approval_requests (
    id SERIAL PRIMARY KEY,
    request_code TEXT NOT NULL UNIQUE,
    incident_id INTEGER NOT NULL REFERENCES incidents(id),
    session_id INTEGER REFERENCES investigation_sessions(id),
    proposed_action TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target TEXT NOT NULL,
    reason TEXT NOT NULL,
    supporting_evidence TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    expected_impact TEXT NOT NULL,
    status TEXT DEFAULT 'Pending' NOT NULL,
    decided_by TEXT,
    decision_note TEXT,
    action_result TEXT,
    created_at TIMESTAMP DEFAULT NOW() NOT NULL,
    decided_at TIMESTAMP
  )`,
  `CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    actor_email TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    details TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT NOW() NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS mcp_integrations (
    id SERIAL PRIMARY KEY,
    server_key TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    transport TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    description TEXT NOT NULL,
    permission_mode TEXT NOT NULL,
    status TEXT DEFAULT 'Connected' NOT NULL,
    enabled BOOLEAN DEFAULT TRUE NOT NULL,
    tools JSONB NOT NULL,
    last_checked_at TIMESTAMP DEFAULT NOW() NOT NULL,
    created_at TIMESTAMP DEFAULT NOW() NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS reports (
    id SERIAL PRIMARY KEY,
    report_code TEXT NOT NULL UNIQUE,
    incident_id INTEGER NOT NULL REFERENCES incidents(id),
    session_id INTEGER REFERENCES investigation_sessions(id),
    title TEXT NOT NULL,
    executive_summary TEXT NOT NULL,
    incident_overview TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    confidence_level TEXT NOT NULL,
    evidence_and_limitations TEXT NOT NULL,
    payload JSONB NOT NULL,
    generated_by TEXT NOT NULL,
    generated_at TIMESTAMP DEFAULT NOW() NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS auth_configs (
    id SERIAL PRIMARY KEY,
    config_key TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    enabled BOOLEAN DEFAULT TRUE NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMP DEFAULT NOW() NOT NULL,
    created_at TIMESTAMP DEFAULT NOW() NOT NULL
  )`,
];

export async function ensureDatabaseSchema(): Promise<void> {
  if (!schemaReadyPromise) {
    schemaReadyPromise = (async () => {
      const pool = createPool();
      const check = await pool.query<{
        roles_tbl: string | null;
        reports_tbl: string | null;
        auth_configs_tbl: string | null;
      }>(
        "SELECT to_regclass('public.roles') AS roles_tbl, to_regclass('public.reports') AS reports_tbl, to_regclass('public.auth_configs') AS auth_configs_tbl"
      );

      if (
        check.rows[0]?.roles_tbl &&
        check.rows[0]?.reports_tbl &&
        check.rows[0]?.auth_configs_tbl
      ) {
        return;
      }

      for (const ddl of SCHEMA_STATEMENTS) {
        await pool.query(ddl);
      }
    })().catch((err) => {
      schemaReadyPromise = null;
      throw err;
    });
  }

  return schemaReadyPromise;
}
