export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';

export type IncidentStatus =
  | 'New'
  | 'Investigating'
  | 'Pending Approval'
  | 'Contained'
  | 'Resolved'
  | 'False Positive';

export type UserRole = 'Admin' | 'Analyst';

export interface AuthUser {
  id: number;
  uid: string;
  email: string;
  displayName: string;
  role: UserRole;
  isActive: boolean;
  lastLoginAt: string | null;
}

export interface SecurityAlertRecord {
  id: number;
  alertCode: string;
  title: string;
  description: string;
  severity: Severity;
  status: IncidentStatus;
  source: string;
  sourceIp: string | null;
  targetHost: string | null;
  affectedUser: string | null;
  rawPayload: string;
  isSample: boolean;
  detectedAt: string;
}

export interface IncidentNote {
  id: string;
  author: string;
  content: string;
  createdAt: string;
}

export interface IncidentRecord {
  id: number;
  incidentCode: string;
  alertId: number | null;
  title: string;
  description: string;
  severity: Severity;
  status: IncidentStatus;
  source: string;
  assignedAnalyst: string;
  notes: IncidentNote[];
  isSample: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface SecurityEventRecord {
  id: number;
  eventCode: string;
  incidentId: number | null;
  correlationGroup: string | null;
  source: string;
  severity: Severity;
  srcIp: string | null;
  dstIp: string | null;
  host: string | null;
  username: string | null;
  eventType: string;
  summary: string;
  rawLog: string;
  isSample: boolean;
  eventTimestamp: string;
}

export interface ThreatIndicatorRecord {
  id: number;
  indicatorValue: string;
  indicatorType: 'ip' | 'domain' | 'url' | 'email' | 'hash' | 'cve';
  incidentId: number | null;
  riskLevel: string;
  isSample: boolean;
  firstSeenAt: string;
  lastSeenAt: string;
}

export interface ThreatIntelResultRecord {
  id: number;
  indicatorId: number;
  indicatorValue?: string;
  indicatorType?: string;
  provider: string;
  providerStatus: 'ok' | 'unconfigured' | 'error';
  riskLevel: string;
  abuseScore: number | null;
  country: string | null;
  asn: string | null;
  reputationSummary: string;
  evidence: Record<string, unknown>;
  conclusion: string;
  isSample: boolean;
  lookedUpAt: string;
}

export interface MitreTechniqueRecord {
  id: number;
  techniqueId: string;
  techniqueName: string;
  tactic: string;
  description: string;
  detectionRecommendations: string;
  incidentId: number | null;
  supportingEvidence: string | null;
  confidence: string;
  isCatalogSeed: boolean;
}

export interface ApprovalRequestRecord {
  id: number;
  requestCode: string;
  incidentId: number;
  incidentCode?: string;
  sessionId: number | null;
  proposedAction: string;
  actionType: string;
  target: string;
  reason: string;
  supportingEvidence: string;
  riskLevel: string;
  expectedImpact: string;
  status: 'Pending' | 'Approved' | 'Rejected';
  decidedBy: string | null;
  decisionNote: string | null;
  actionResult: string | null;
  createdAt: string;
  decidedAt: string | null;
}

export interface InvestigationEvidenceRecord {
  id: number;
  sessionId: number;
  stepNumber: number;
  phase: string;
  toolServer: string | null;
  toolName: string | null;
  toolArgs: Record<string, unknown> | null;
  toolResult: unknown;
  reasoning: string | null;
  createdAt: string;
}

export interface InvestigationSessionRecord {
  id: number;
  sessionCode: string;
  incidentId: number | null;
  mode: string;
  status: string;
  initiatedBy: string;
  riskScore: number;
  confidenceScore: number;
  summary: string | null;
  recommendations: string[];
  errorMessage: string | null;
  createdAt: string;
  completedAt: string | null;
  evidence?: InvestigationEvidenceRecord[];
}

export interface McpToolConfig {
  name: string;
  description: string;
  permission: 'read_only' | 'action_capable';
  enabled: boolean;
  parametersSchema: Record<string, unknown>;
}

export interface McpIntegrationRecord {
  id: number;
  serverKey: string;
  name: string;
  transport: string;
  endpoint: string;
  description: string;
  permissionMode: 'read_only' | 'action_capable';
  status: string;
  enabled: boolean;
  tools: McpToolConfig[];
  lastCheckedAt: string;
}

export interface ReportRecord {
  id: number;
  reportCode: string;
  incidentId: number;
  sessionId: number | null;
  title: string;
  executiveSummary: string;
  incidentOverview: string;
  riskScore: number;
  confidenceLevel: string;
  evidenceAndLimitations: string;
  payload: Record<string, unknown>;
  generatedBy: string;
  generatedAt: string;
}

export interface AuditLogRecord {
  id: number;
  actorEmail: string;
  actorRole: string;
  action: string;
  resourceType: string;
  resourceId: string;
  details: string;
  createdAt: string;
}

export interface ProviderConfigStatus {
  geminiConfigured: boolean;
  virusTotalConfigured: boolean;
  abuseIpDbConfigured: boolean;
  urlScanConfigured: boolean;
  nvdConfigured: boolean;
  urlHausPublicEnabled: boolean;
}

export interface ReviewerAccessStatus {
  configured: boolean;
  source: 'env' | 'database' | 'unconfigured';
  email: string;
  enabled: boolean;
}

export interface WorkspaceBootstrapResponse {
  user: AuthUser;
  alerts: SecurityAlertRecord[];
  incidents: IncidentRecord[];
  events: SecurityEventRecord[];
  indicators: ThreatIndicatorRecord[];
  intelResults: ThreatIntelResultRecord[];
  mitreTechniques: MitreTechniqueRecord[];
  sessions: InvestigationSessionRecord[];
  evidence: InvestigationEvidenceRecord[];
  approvals: ApprovalRequestRecord[];
  reports: ReportRecord[];
  mcpIntegrations: McpIntegrationRecord[];
  auditLogs: AuditLogRecord[];
  providers: ProviderConfigStatus;
  reviewerAccess?: ReviewerAccessStatus;
}
