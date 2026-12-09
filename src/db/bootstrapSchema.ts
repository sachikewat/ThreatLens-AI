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
        !check.rows[0]?.roles_tbl ||
        !check.rows[0]?.reports_tbl ||
        !check.rows[0]?.auth_configs_tbl
      ) {
        for (const ddl of SCHEMA_STATEMENTS) {
          await pool.query(ddl);
        }
      }

      // Idempotent DML cleanup: strip legacy [DEMO] labels from existing rows without requiring table-owner DDL
      try {
        await pool.query(`
          UPDATE security_alerts
          SET
            alert_code = CASE
              WHEN alert_code LIKE '%DEMO%' AND EXISTS (
                SELECT 1 FROM security_alerts s2 WHERE s2.alert_code = REPLACE(security_alerts.alert_code, 'ALT-DEMO-', 'ALT-') AND s2.id <> security_alerts.id
              ) THEN 'ALT-' || id || '-S'
              ELSE REPLACE(alert_code, 'ALT-DEMO-', 'ALT-')
            END,
            title = TRIM(REPLACE(REPLACE(title, '[DEMO] ', ''), '[DEMO]', '')),
            description = TRIM(REPLACE(description, 'Sample incident: ', '')),
            source = REPLACE(source, ' (Demo)', ''),
            raw_payload = REPLACE(raw_payload, '"demo":true', '"sample":true')
          WHERE alert_code LIKE '%DEMO%' OR title ILIKE '%demo%' OR description LIKE 'Sample incident:%' OR source ILIKE '%demo%' OR raw_payload ILIKE '%demo%';
        `);

        await pool.query(`
          UPDATE incidents
          SET
            incident_code = CASE
              WHEN incident_code LIKE '%DEMO%' AND EXISTS (
                SELECT 1 FROM incidents i2 WHERE i2.incident_code = REPLACE(incidents.incident_code, 'INC-DEMO-', 'INC-') AND i2.id <> incidents.id
              ) THEN 'INC-' || id || '-S'
              ELSE REPLACE(incident_code, 'INC-DEMO-', 'INC-')
            END,
            title = TRIM(REPLACE(REPLACE(title, '[DEMO] ', ''), '[DEMO]', '')),
            description = TRIM(REPLACE(description, 'Sample incident: ', '')),
            source = REPLACE(source, ' (Demo)', ''),
            notes = REPLACE(REPLACE(notes::text, '[DEMO] ', ''), 'note-demo-', 'note-sample-')::jsonb
          WHERE incident_code LIKE '%DEMO%' OR title ILIKE '%demo%' OR description LIKE 'Sample incident:%' OR source ILIKE '%demo%' OR notes::text ILIKE '%demo%';
        `);

        await pool.query(`
          UPDATE security_events
          SET
            event_code = CASE
              WHEN event_code LIKE '%DEMO%' AND EXISTS (
                SELECT 1 FROM security_events e2 WHERE e2.event_code = REPLACE(security_events.event_code, 'EVT-DEMO-', 'EVT-') AND e2.id <> security_events.id
              ) THEN 'EVT-' || id || '-S'
              ELSE REPLACE(event_code, 'EVT-DEMO-', 'EVT-')
            END,
            correlation_group = REPLACE(correlation_group, 'CORR-DEMO-', 'CORR-'),
            summary = TRIM(REPLACE(REPLACE(summary, '[DEMO] ', ''), '[DEMO]', ''))
          WHERE event_code LIKE '%DEMO%' OR correlation_group LIKE '%DEMO%' OR summary ILIKE '%demo%';
        `);

        await pool.query(`
          UPDATE threat_intelligence_results
          SET
            provider = CASE WHEN provider = 'Demo Sample Feed' THEN 'Baseline Threat Feed' ELSE provider END,
            reputation_summary = TRIM(REPLACE(REPLACE(reputation_summary, '[DEMO SAMPLE] ', ''), '[DEMO] ', '')),
            conclusion = TRIM(REPLACE(REPLACE(REPLACE(conclusion, '[DEMO SAMPLE] ', ''), ' (Demo Sample)', ''), '[DEMO] ', ''))
          WHERE provider ILIKE '%demo%' OR reputation_summary ILIKE '%demo%' OR conclusion ILIKE '%demo%';
        `);

        await pool.query(`
          UPDATE approval_requests
          SET
            request_code = CASE
              WHEN request_code LIKE '%DEMO%' AND EXISTS (
                SELECT 1 FROM approval_requests a2 WHERE a2.request_code = REPLACE(approval_requests.request_code, 'APR-DEMO-', 'APR-') AND a2.id <> approval_requests.id
              ) THEN 'APR-' || id || '-S'
              ELSE REPLACE(request_code, 'APR-DEMO-', 'APR-')
            END,
            reason = TRIM(REPLACE(REPLACE(reason, '[DEMO] ', ''), '[DEMO]', '')),
            supporting_evidence = REPLACE(supporting_evidence, 'EVT-DEMO-', 'EVT-'),
            decision_note = CASE
              WHEN decision_note IS NOT NULL THEN TRIM(REPLACE(REPLACE(REPLACE(decision_note, '[DEMO] ', ''), 'during demo walkthrough', 'during baseline review'), '[DEMO]', ''))
              ELSE NULL
            END
          WHERE request_code LIKE '%DEMO%' OR reason ILIKE '%demo%' OR supporting_evidence LIKE '%DEMO%' OR decision_note ILIKE '%demo%';
        `);

        await pool.query(`
          UPDATE mitre_techniques
          SET supporting_evidence = REPLACE(REPLACE(supporting_evidence, 'EVT-DEMO-', 'EVT-'), '[DEMO] ', '')
          WHERE supporting_evidence ILIKE '%demo%';
        `);

        const cleanExpr = (col: string) => `
          REPLACE(
            REPLACE(
              REPLACE(
                REPLACE(
                  REPLACE(
                    REPLACE(
                      REPLACE(
                        REPLACE(
                          REPLACE(
                            REPLACE(
                              REPLACE(
                                REPLACE(
                                  REPLACE(
                                    REPLACE(
                                      REPLACE(${col}, 'ALT-DEMO-', 'ALT-'),
                                      'INC-DEMO-', 'INC-'
                                    ),
                                    'EVT-DEMO-', 'EVT-'
                                  ),
                                  'CORR-DEMO-', 'CORR-'
                                ),
                                'APR-DEMO-', 'APR-'
                              ),
                              '[DEMO SAMPLE] ', ''
                            ),
                            '[DEMO] ', ''
                          ),
                          '[DEMO]', ''
                        ),
                        'Demo Sample Feed', 'Baseline Threat Feed'
                      ),
                      ' (Demo Sample)', ''
                    ),
                    ' (Demo)', ''
                  ),
                  '"isDemo":', '"isSample":'
                ),
                '(demo samples)', '(threat intel)'
              ),
              'demo threat feed', 'baseline threat feed'
            ),
            'Is Demo Sample Incident:', 'Is Sample Incident:'
          )
        `;

        await pool.query(`
          UPDATE investigation_sessions
          SET
            mode = CASE WHEN mode = 'demo' THEN 'sample' ELSE mode END,
            summary = CASE WHEN summary IS NOT NULL THEN ${cleanExpr('summary')} ELSE NULL END
          WHERE mode = 'demo' OR summary ILIKE '%demo%';
        `);

        await pool.query(`
          UPDATE investigation_evidence
          SET
            reasoning = CASE WHEN reasoning IS NOT NULL THEN ${cleanExpr('reasoning')} ELSE NULL END,
            tool_args = CASE WHEN tool_args IS NOT NULL AND tool_args::text ILIKE '%demo%' THEN (${cleanExpr('tool_args::text')})::jsonb ELSE tool_args END,
            tool_result = CASE WHEN tool_result IS NOT NULL AND tool_result::text ILIKE '%demo%' THEN (${cleanExpr('tool_result::text')})::jsonb ELSE tool_result END
          WHERE reasoning ILIKE '%demo%' OR tool_args::text ILIKE '%demo%' OR tool_result::text ILIKE '%demo%';
        `);

        await pool.query(`
          UPDATE reports
          SET
            report_code = CASE
              WHEN report_code LIKE '%DEMO%' AND EXISTS (
                SELECT 1 FROM reports r2 WHERE r2.report_code = REPLACE(reports.report_code, 'INC-DEMO-', 'INC-') AND r2.id <> reports.id
              ) THEN 'RPT-' || id || '-S'
              ELSE REPLACE(report_code, 'INC-DEMO-', 'INC-')
            END,
            title = REPLACE(REPLACE(title, '[DEMO] ', ''), '[DEMO]', ''),
            executive_summary = ${cleanExpr('executive_summary')},
            incident_overview = ${cleanExpr('incident_overview')},
            evidence_and_limitations = ${cleanExpr('evidence_and_limitations')},
            payload = CASE WHEN payload::text ILIKE '%demo%' THEN (${cleanExpr('payload::text')})::jsonb ELSE payload END
          WHERE report_code LIKE '%DEMO%' OR title ILIKE '%demo%' OR executive_summary ILIKE '%demo%' OR incident_overview ILIKE '%demo%' OR evidence_and_limitations ILIKE '%demo%' OR payload::text ILIKE '%demo%';
        `);

        await pool.query(`
          UPDATE audit_logs
          SET
            action = REPLACE(action, 'DEMO_DATASET_', 'SAMPLE_DATASET_'),
            resource_id = REPLACE(CASE WHEN resource_id = 'DEMO' THEN 'SAMPLE' ELSE resource_id END, 'INC-DEMO-', 'INC-'),
            details = REPLACE(REPLACE(details, 'sample demo ', 'sample '), 'demo ', 'sample ')
          WHERE action LIKE '%DEMO%' OR resource_id LIKE '%DEMO%' OR details ILIKE '%demo%';
        `);
      } catch (cleanupErr) {
        console.warn('Non-fatal legacy label cleanup warning:', cleanupErr);
      }
    })().catch((err) => {
      schemaReadyPromise = null;
      throw err;
    });
  }

  return schemaReadyPromise;
}
