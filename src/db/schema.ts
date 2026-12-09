import { relations } from 'drizzle-orm';
import {
  boolean,
  integer,
  jsonb,
  pgTable,
  serial,
  text,
  timestamp,
} from 'drizzle-orm/pg-core';

// 1. Roles
export const roles = pgTable('roles', {
  id: serial('id').primaryKey(),
  name: text('name').notNull().unique(), // 'Admin' | 'Analyst'
  description: text('description').notNull(),
  permissions: jsonb('permissions').$type<string[]>().notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// 2. Users (linked to Firebase Auth UID)
export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(),
  email: text('email').notNull(),
  displayName: text('display_name').notNull(),
  roleId: integer('role_id')
    .references(() => roles.id)
    .notNull(),
  isActive: boolean('is_active').default(true).notNull(),
  lastLoginAt: timestamp('last_login_at').defaultNow(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// 3. SecurityAlerts
export const securityAlerts = pgTable('security_alerts', {
  id: serial('id').primaryKey(),
  alertCode: text('alert_code').notNull().unique(),
  title: text('title').notNull(),
  description: text('description').notNull(),
  severity: text('severity').notNull(), // 'Critical' | 'High' | 'Medium' | 'Low'
  status: text('status').notNull(), // 'New' | 'Investigating' | 'Pending Approval' | 'Contained' | 'Resolved' | 'False Positive'
  source: text('source').notNull(),
  sourceIp: text('source_ip'),
  targetHost: text('target_host'),
  affectedUser: text('affected_user'),
  rawPayload: text('raw_payload').notNull(),
  isSample: boolean('is_demo').default(false).notNull(),
  detectedAt: timestamp('detected_at').defaultNow().notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// 4. Incidents
export const incidents = pgTable('incidents', {
  id: serial('id').primaryKey(),
  incidentCode: text('incident_code').notNull().unique(),
  alertId: integer('alert_id').references(() => securityAlerts.id),
  title: text('title').notNull(),
  description: text('description').notNull(),
  severity: text('severity').notNull(),
  status: text('status').notNull(), // 'New' | 'Investigating' | 'Pending Approval' | 'Contained' | 'Resolved' | 'False Positive'
  source: text('source').notNull(),
  assignedAnalyst: text('assigned_analyst').default('Unassigned').notNull(),
  notes: jsonb('notes')
    .$type<{ id: string; author: string; content: string; createdAt: string }[]>()
    .default([])
    .notNull(),
  isSample: boolean('is_demo').default(false).notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

// 5. SecurityEvents
export const securityEvents = pgTable('security_events', {
  id: serial('id').primaryKey(),
  eventCode: text('event_code').notNull().unique(),
  incidentId: integer('incident_id').references(() => incidents.id),
  correlationGroup: text('correlation_group'),
  source: text('source').notNull(), // 'Auth' | 'Network' | 'Firewall' | 'Server' | 'EDR' | 'DNS'
  severity: text('severity').notNull(),
  srcIp: text('src_ip'),
  dstIp: text('dst_ip'),
  host: text('host'),
  username: text('username'),
  eventType: text('event_type').notNull(),
  summary: text('summary').notNull(),
  rawLog: text('raw_log').notNull(),
  isSample: boolean('is_demo').default(false).notNull(),
  eventTimestamp: timestamp('event_timestamp').defaultNow().notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// 6. InvestigationSessions
export const investigationSessions = pgTable('investigation_sessions', {
  id: serial('id').primaryKey(),
  sessionCode: text('session_code').notNull().unique(),
  incidentId: integer('incident_id').references(() => incidents.id),
  mode: text('mode').notNull(), // 'live_ai' | 'sample' | 'chat'
  status: text('status').notNull(), // 'running' | 'completed' | 'error'
  initiatedBy: text('initiated_by').notNull(),
  riskScore: integer('risk_score').default(0).notNull(),
  confidenceScore: integer('confidence_score').default(0).notNull(),
  summary: text('summary'),
  recommendations: jsonb('recommendations').$type<string[]>().default([]).notNull(),
  errorMessage: text('error_message'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  completedAt: timestamp('completed_at'),
});

// 7. InvestigationEvidence
export const investigationEvidence = pgTable('investigation_evidence', {
  id: serial('id').primaryKey(),
  sessionId: integer('session_id')
    .references(() => investigationSessions.id)
    .notNull(),
  stepNumber: integer('step_number').notNull(),
  phase: text('phase').notNull(),
  toolServer: text('tool_server'),
  toolName: text('tool_name'),
  toolArgs: jsonb('tool_args').$type<Record<string, unknown>>(),
  toolResult: jsonb('tool_result').$type<unknown>(),
  reasoning: text('reasoning'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// 8. ThreatIndicators
export const threatIndicators = pgTable('threat_indicators', {
  id: serial('id').primaryKey(),
  indicatorValue: text('indicator_value').notNull().unique(),
  indicatorType: text('indicator_type').notNull(), // 'ip' | 'domain' | 'url' | 'email' | 'hash' | 'cve'
  incidentId: integer('incident_id').references(() => incidents.id),
  riskLevel: text('risk_level').default('Unknown').notNull(),
  isSample: boolean('is_demo').default(false).notNull(),
  firstSeenAt: timestamp('first_seen_at').defaultNow().notNull(),
  lastSeenAt: timestamp('last_seen_at').defaultNow().notNull(),
});

// 9. ThreatIntelligenceResults
export const threatIntelligenceResults = pgTable('threat_intelligence_results', {
  id: serial('id').primaryKey(),
  indicatorId: integer('indicator_id')
    .references(() => threatIndicators.id)
    .notNull(),
  provider: text('provider').notNull(), // 'VirusTotal' | 'AbuseIPDB' | 'URLhaus' | 'URLScan.io' | 'NVD' | 'Baseline Threat Feed'
  providerStatus: text('provider_status').notNull(), // 'ok' | 'unconfigured' | 'error'
  riskLevel: text('risk_level').notNull(),
  abuseScore: integer('abuse_score'),
  country: text('country'),
  asn: text('asn'),
  reputationSummary: text('reputation_summary').notNull(),
  evidence: jsonb('evidence').$type<Record<string, unknown>>().notNull(),
  conclusion: text('conclusion').notNull(),
  isSample: boolean('is_demo').default(false).notNull(),
  lookedUpAt: timestamp('looked_up_at').defaultNow().notNull(),
});

// 10. MITRETechniques
export const mitreTechniques = pgTable('mitre_techniques', {
  id: serial('id').primaryKey(),
  techniqueId: text('technique_id').notNull(),
  techniqueName: text('technique_name').notNull(),
  tactic: text('tactic').notNull(),
  description: text('description').notNull(),
  detectionRecommendations: text('detection_recommendations').notNull(),
  incidentId: integer('incident_id').references(() => incidents.id),
  supportingEvidence: text('supporting_evidence'),
  confidence: text('confidence').default('Medium').notNull(),
  isCatalogSeed: boolean('is_catalog_seed').default(false).notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// 11. ApprovalRequests
export const approvalRequests = pgTable('approval_requests', {
  id: serial('id').primaryKey(),
  requestCode: text('request_code').notNull().unique(),
  incidentId: integer('incident_id')
    .references(() => incidents.id)
    .notNull(),
  sessionId: integer('session_id').references(() => investigationSessions.id),
  proposedAction: text('proposed_action').notNull(),
  actionType: text('action_type').notNull(), // 'block_ip' | 'block_domain' | 'disable_account' | 'isolate_endpoint' | 'quarantine_file'
  target: text('target').notNull(),
  reason: text('reason').notNull(),
  supportingEvidence: text('supporting_evidence').notNull(),
  riskLevel: text('risk_level').notNull(),
  expectedImpact: text('expected_impact').notNull(),
  status: text('status').default('Pending').notNull(), // 'Pending' | 'Approved' | 'Rejected'
  decidedBy: text('decided_by'),
  decisionNote: text('decision_note'),
  actionResult: text('action_result'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  decidedAt: timestamp('decided_at'),
});

// 12. AuditLogs
export const auditLogs = pgTable('audit_logs', {
  id: serial('id').primaryKey(),
  actorEmail: text('actor_email').notNull(),
  actorRole: text('actor_role').notNull(),
  action: text('action').notNull(),
  resourceType: text('resource_type').notNull(),
  resourceId: text('resource_id').notNull(),
  details: text('details').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// 13. MCPIntegrations
export const mcpIntegrations = pgTable('mcp_integrations', {
  id: serial('id').primaryKey(),
  serverKey: text('server_key').notNull().unique(),
  name: text('name').notNull(),
  transport: text('transport').notNull(),
  endpoint: text('endpoint').notNull(),
  description: text('description').notNull(),
  permissionMode: text('permission_mode').notNull(), // 'read_only' | 'action_capable'
  status: text('status').default('Connected').notNull(), // 'Connected' | 'Disabled' | 'Error'
  enabled: boolean('enabled').default(true).notNull(),
  tools: jsonb('tools')
    .$type<
      {
        name: string;
        description: string;
        permission: 'read_only' | 'action_capable';
        enabled: boolean;
        parametersSchema: Record<string, unknown>;
      }[]
    >()
    .notNull(),
  lastCheckedAt: timestamp('last_checked_at').defaultNow().notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// 14. Reports
export const reports = pgTable('reports', {
  id: serial('id').primaryKey(),
  reportCode: text('report_code').notNull().unique(),
  incidentId: integer('incident_id')
    .references(() => incidents.id)
    .notNull(),
  sessionId: integer('session_id').references(() => investigationSessions.id),
  title: text('title').notNull(),
  executiveSummary: text('executive_summary').notNull(),
  incidentOverview: text('incident_overview').notNull(),
  riskScore: integer('risk_score').notNull(),
  confidenceLevel: text('confidence_level').notNull(),
  evidenceAndLimitations: text('evidence_and_limitations').notNull(),
  payload: jsonb('payload').$type<Record<string, unknown>>().notNull(),
  generatedBy: text('generated_by').notNull(),
  generatedAt: timestamp('generated_at').defaultNow().notNull(),
});

// 15. AuthConfigs (hashed reviewer access configuration)
export const authConfigs = pgTable('auth_configs', {
  id: serial('id').primaryKey(),
  configKey: text('config_key').notNull().unique(),
  email: text('email').notNull(),
  passwordHash: text('password_hash').notNull(),
  enabled: boolean('enabled').default(true).notNull(),
  updatedBy: text('updated_by').notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// Relations
export const rolesRelations = relations(roles, ({ many }) => ({
  users: many(users),
}));

export const usersRelations = relations(users, ({ one }) => ({
  role: one(roles, {
    fields: [users.roleId],
    references: [roles.id],
  }),
}));

export const incidentsRelations = relations(incidents, ({ one, many }) => ({
  alert: one(securityAlerts, {
    fields: [incidents.alertId],
    references: [securityAlerts.id],
  }),
  events: many(securityEvents),
  sessions: many(investigationSessions),
  indicators: many(threatIndicators),
  mitreMappings: many(mitreTechniques),
  approvals: many(approvalRequests),
  reports: many(reports),
}));

export const investigationSessionsRelations = relations(
  investigationSessions,
  ({ one, many }) => ({
    incident: one(incidents, {
      fields: [investigationSessions.incidentId],
      references: [incidents.id],
    }),
    evidence: many(investigationEvidence),
  })
);

export const threatIndicatorsRelations = relations(threatIndicators, ({ many }) => ({
  results: many(threatIntelligenceResults),
}));
