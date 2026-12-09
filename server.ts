import 'dotenv/config';
import express from 'express';
import rateLimit from 'express-rate-limit';
import path from 'path';
import { fileURLToPath } from 'url';
import { desc, eq } from 'drizzle-orm';
import { createServer as createViteServer } from 'vite';
import { db } from './src/db/index.ts';
import {
  approvalRequests,
  auditLogs,
  incidents,
  investigationEvidence,
  investigationSessions,
  mcpIntegrations,
  mitreTechniques,
  reports,
  securityAlerts,
  securityEvents,
  threatIndicators,
  threatIntelligenceResults,
} from './src/db/schema.ts';
import { clearSampleDataset, ensureSystemSeeds, seedSampleDataset } from './src/db/seed.ts';
import { listUsersWithRoles, updateUserRoleOrStatus, writeAuditLog } from './src/db/users.ts';
import { AuthRequest, requireAdmin, requireAuth } from './src/middleware/auth.ts';
import {
  executeAgentTool,
  runAutonomousIncidentInvestigation,
  runInvestigationChat,
} from './src/services/aiAgent.ts';
import { analyzeAndStoreLogs, correlateEventsIntoIncident } from './src/services/logAnalyzer.ts';
import {
  detectIndicatorType,
  getProviderConfigStatus,
  lookupThreatIntelligence,
} from './src/services/threatIntel.ts';
import {
  authenticateReviewer,
  getReviewerStatus,
  ReviewerAuthError,
  setupInitialReviewerCredentials,
  updateReviewerConfigByAdmin,
} from './src/lib/reviewerAuth.ts';
import { McpToolConfig, Severity } from './src/types/threatlens.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT) || 3000;

async function buildBootstrapPayload(user: AuthRequest['authUser']) {
  await ensureSystemSeeds();

  const [
    alertRows,
    incidentRows,
    eventRows,
    indicatorRows,
    intelRows,
    mitreRows,
    sessionRows,
    evidenceRows,
    approvalRows,
    reportRows,
    mcpRows,
    auditRows,
  ] = await Promise.all([
    db.select().from(securityAlerts).orderBy(desc(securityAlerts.detectedAt)),
    db.select().from(incidents).orderBy(desc(incidents.createdAt)),
    db.select().from(securityEvents).orderBy(desc(securityEvents.eventTimestamp)).limit(250),
    db.select().from(threatIndicators).orderBy(desc(threatIndicators.lastSeenAt)),
    db.select().from(threatIntelligenceResults).orderBy(desc(threatIntelligenceResults.lookedUpAt)),
    db.select().from(mitreTechniques).orderBy(desc(mitreTechniques.createdAt)),
    db.select().from(investigationSessions).orderBy(desc(investigationSessions.createdAt)),
    db.select().from(investigationEvidence).orderBy(investigationEvidence.stepNumber),
    db.select().from(approvalRequests).orderBy(desc(approvalRequests.createdAt)),
    db.select().from(reports).orderBy(desc(reports.generatedAt)),
    db.select().from(mcpIntegrations).orderBy(mcpIntegrations.id),
    db.select().from(auditLogs).orderBy(desc(auditLogs.createdAt)).limit(100),
  ]);

  const indicatorMap = new Map(indicatorRows.map((i) => [i.id, i]));
  const incidentMap = new Map(incidentRows.map((i) => [i.id, i]));

  const reviewerAccess = await getReviewerStatus();

  return {
    user,
    alerts: alertRows,
    incidents: incidentRows,
    events: eventRows,
    indicators: indicatorRows,
    intelResults: intelRows.map((r) => ({
      ...r,
      indicatorValue: indicatorMap.get(r.indicatorId)?.indicatorValue,
      indicatorType: indicatorMap.get(r.indicatorId)?.indicatorType,
    })),
    mitreTechniques: mitreRows,
    sessions: sessionRows,
    evidence: evidenceRows,
    approvals: approvalRows.map((a) => ({
      ...a,
      incidentCode: incidentMap.get(a.incidentId)?.incidentCode,
    })),
    reports: reportRows,
    mcpIntegrations: mcpRows,
    auditLogs: auditRows,
    providers: getProviderConfigStatus(),
    reviewerAccess,
  };
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '6mb' }));

  const apiLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 120,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Rate limit exceeded. Please wait briefly before retrying.' },
  });

  app.use('/api', apiLimiter);

  const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 25,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many authentication attempts. Please wait a few minutes.' },
  });

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'ThreatLens AI' });
  });

  // Reviewer credentials status, first-run setup, login, and admin management
  app.get('/api/auth/reviewer-status', async (_req, res) => {
    try {
      const status = await getReviewerStatus();
      res.json(status);
    } catch (error) {
      console.error('Reviewer status error:', error);
      res.status(500).json({ error: 'Failed to check reviewer access status.' });
    }
  });

  app.post('/api/auth/reviewer-setup', authLimiter, async (req, res) => {
    try {
      const body = (req.body || {}) as Record<string, unknown>;
      const email = typeof body.email === 'string' ? body.email : '';
      const password = typeof body.password === 'string' ? body.password : '';
      const result = await setupInitialReviewerCredentials(email, password);
      res.json(result);
    } catch (error) {
      if (error instanceof ReviewerAuthError) {
        res.status(error.status).json({ error: error.message });
        return;
      }
      console.error('Reviewer setup error:', error);
      res.status(500).json({ error: 'Failed to set up reviewer credentials.' });
    }
  });

  app.post('/api/auth/reviewer-login', authLimiter, async (req, res) => {
    try {
      const body = (req.body || {}) as Record<string, unknown>;
      const email = typeof body.email === 'string' ? body.email : '';
      const password = typeof body.password === 'string' ? body.password : '';
      const result = await authenticateReviewer(email, password);
      res.json(result);
    } catch (error) {
      if (error instanceof ReviewerAuthError) {
        res.status(error.status).json({ error: error.message });
        return;
      }
      console.error('Reviewer login error:', error);
      res.status(500).json({ error: 'Reviewer authentication failed.' });
    }
  });

  app.post('/api/auth/reviewer-config', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    try {
      const body = (req.body || {}) as Record<string, unknown>;
      const email = typeof body.email === 'string' ? body.email : undefined;
      const password = typeof body.password === 'string' ? body.password : undefined;
      const enabled = typeof body.enabled === 'boolean' ? body.enabled : undefined;
      const status = await updateReviewerConfigByAdmin(
        req.authUser!.email,
        req.authUser!.role,
        { email, password, enabled }
      );
      res.json({ status });
    } catch (error) {
      if (error instanceof ReviewerAuthError) {
        res.status(error.status).json({ error: error.message });
        return;
      }
      console.error('Update reviewer config error:', error);
      res.status(500).json({ error: 'Failed to update reviewer credentials.' });
    }
  });

  // Bootstrap all SOC workspace data for authenticated user
  app.get('/api/bootstrap', requireAuth, async (req: AuthRequest, res) => {
    try {
      const data = await buildBootstrapPayload(req.authUser!);
      res.json(data);
    } catch (error) {
      console.error('Bootstrap error:', error);
      res.status(500).json({ error: 'Failed to load ThreatLens AI workspace.' });
    }
  });

  // Sample dataset: load / clear sample security telemetry
  app.post('/api/sample/load', requireAuth, async (req: AuthRequest, res) => {
    try {
      const result = await seedSampleDataset(req.authUser!.email);
      const data = await buildBootstrapPayload(req.authUser!);
      res.json({ ...result, workspace: data });
    } catch (error) {
      console.error('Sample load error:', error);
      res.status(500).json({ error: 'Failed to load sample dataset.' });
    }
  });

  app.post('/api/sample/clear', requireAuth, async (req: AuthRequest, res) => {
    try {
      await clearSampleDataset(req.authUser!.email);
      const data = await buildBootstrapPayload(req.authUser!);
      res.json({ cleared: true, workspace: data });
    } catch (error) {
      console.error('Sample clear error:', error);
      res.status(500).json({ error: 'Failed to clear sample dataset.' });
    }
  });

  // Security Alerts & Incident creation
  app.post('/api/alerts', requireAuth, async (req: AuthRequest, res) => {
    try {
      const body = req.body as Record<string, unknown>;
      const title = typeof body.title === 'string' ? body.title.trim() : '';
      const description = typeof body.description === 'string' ? body.description.trim() : '';
      const source = typeof body.source === 'string' ? body.source.trim() : 'Manual Ingestion';
      const sourceIp = typeof body.sourceIp === 'string' ? body.sourceIp.trim() : null;
      const targetHost = typeof body.targetHost === 'string' ? body.targetHost.trim() : null;
      const affectedUser = typeof body.affectedUser === 'string' ? body.affectedUser.trim() : null;
      const rawPayload = typeof body.rawPayload === 'string' ? body.rawPayload.trim() : description;
      const sevRaw = typeof body.severity === 'string' ? body.severity : 'High';
      const severity: Severity =
        sevRaw === 'Critical' || sevRaw === 'High' || sevRaw === 'Medium' || sevRaw === 'Low'
          ? sevRaw
          : 'High';

      if (!title || !description) {
        res.status(400).json({ error: 'Alert title and description are required.' });
        return;
      }

      const suffix = Date.now().toString(36).toUpperCase();
      const insertedAlert = await db
        .insert(securityAlerts)
        .values({
          alertCode: `ALT-${suffix}`,
          title: title.slice(0, 180),
          description: description.slice(0, 2000),
          severity,
          status: 'New',
          source: source.slice(0, 100),
          sourceIp: sourceIp ? sourceIp.slice(0, 64) : null,
          targetHost: targetHost ? targetHost.slice(0, 100) : null,
          affectedUser: affectedUser ? affectedUser.slice(0, 100) : null,
          rawPayload: rawPayload.slice(0, 8000),
          isSample: false,
        })
        .returning();

      const insertedIncident = await db
        .insert(incidents)
        .values({
          incidentCode: `INC-${suffix}`,
          alertId: insertedAlert[0].id,
          title: insertedAlert[0].title,
          description: insertedAlert[0].description,
          severity,
          status: 'New',
          source: insertedAlert[0].source,
          assignedAnalyst: req.authUser!.email,
          notes: [],
          isSample: false,
        })
        .returning();

      await writeAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.role,
        action: 'ALERT_INGESTED',
        resourceType: 'SecurityAlert',
        resourceId: insertedAlert[0].alertCode,
        details: `Created alert ${insertedAlert[0].alertCode} and incident ${insertedIncident[0].incidentCode}.`,
      });

      const workspace = await buildBootstrapPayload(req.authUser!);
      res.status(201).json({
        alert: insertedAlert[0],
        incident: insertedIncident[0],
        workspace,
      });
    } catch (error) {
      console.error('Create alert error:', error);
      res.status(500).json({ error: 'Failed to create security alert.' });
    }
  });

  // Incident Management: status, assignee, investigation notes
  app.patch('/api/incidents/:id', requireAuth, async (req: AuthRequest, res) => {
    try {
      const incidentId = Number(req.params.id);
      if (!Number.isInteger(incidentId)) {
        res.status(400).json({ error: 'Invalid incident ID.' });
        return;
      }

      const existing = await db.select().from(incidents).where(eq(incidents.id, incidentId));
      if (existing.length === 0) {
        res.status(404).json({ error: 'Incident not found.' });
        return;
      }

      const body = req.body as Record<string, unknown>;
      const validStatuses = new Set([
        'New',
        'Investigating',
        'Pending Approval',
        'Contained',
        'Resolved',
        'False Positive',
      ]);

      const patch: Partial<typeof incidents.$inferInsert> = {
        updatedAt: new Date(),
      };

      if (typeof body.status === 'string' && validStatuses.has(body.status)) {
        patch.status = body.status;
      }
      if (typeof body.assignedAnalyst === 'string' && body.assignedAnalyst.trim()) {
        patch.assignedAnalyst = body.assignedAnalyst.trim().slice(0, 100);
      }
      if (typeof body.newNote === 'string' && body.newNote.trim()) {
        const currentNotes = existing[0].notes || [];
        patch.notes = [
          ...currentNotes,
          {
            id: `note-${Date.now()}`,
            author: req.authUser!.email,
            content: body.newNote.trim().slice(0, 1500),
            createdAt: new Date().toISOString(),
          },
        ];
      }

      const updated = await db
        .update(incidents)
        .set(patch)
        .where(eq(incidents.id, incidentId))
        .returning();

      if (existing[0].alertId && patch.status) {
        await db
          .update(securityAlerts)
          .set({ status: patch.status })
          .where(eq(securityAlerts.id, existing[0].alertId));
      }

      await writeAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.role,
        action: 'INCIDENT_UPDATED',
        resourceType: 'Incident',
        resourceId: existing[0].incidentCode,
        details: `Updated status=${patch.status || existing[0].status}${body.newNote ? ' + added note' : ''}.`,
      });

      const workspace = await buildBootstrapPayload(req.authUser!);
      res.json({ incident: updated[0], workspace });
    } catch (error) {
      console.error('Update incident error:', error);
      res.status(500).json({ error: 'Failed to update incident.' });
    }
  });

  // Autonomous AI Investigation (SSE streaming)
  app.post('/api/investigate/:incidentId', requireAuth, async (req: AuthRequest, res) => {
    const incidentId = Number(req.params.incidentId);
    if (!Number.isInteger(incidentId)) {
      res.status(400).json({ error: 'Invalid incident ID.' });
      return;
    }

    const body = (req.body || {}) as Record<string, unknown>;
    const sampleMode = Boolean(body.sampleMode);

    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    const sendEvent = (payload: Record<string, unknown>) => {
      res.write(`data: ${JSON.stringify(payload)}\n\n`);
    };

    try {
      await runAutonomousIncidentInvestigation({
        incidentId,
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.role,
        sampleMode,
        emit: (evt) => {
          sendEvent(evt);
        },
      });
      const workspace = await buildBootstrapPayload(req.authUser!);
      sendEvent({ type: 'workspace', workspace });
    } catch (err) {
      sendEvent({
        type: 'error',
        message: err instanceof Error ? err.message : 'Investigation failed.',
      });
    } finally {
      res.end();
    }
  });

  // Interactive AI Investigation Chat
  app.post('/api/chat', requireAuth, async (req: AuthRequest, res) => {
    try {
      const body = req.body as Record<string, unknown>;
      const message = typeof body.message === 'string' ? body.message.trim() : '';
      const history = Array.isArray(body.history)
        ? (body.history as { role: 'user' | 'assistant'; content: string }[])
        : [];
      const incidentId =
        typeof body.incidentId === 'number' ? body.incidentId : undefined;
      const sampleMode = Boolean(body.sampleMode);

      if (!message) {
        res.status(400).json({ error: 'Chat message is required.' });
        return;
      }

      const result = await runInvestigationChat({
        message: message.slice(0, 2000),
        history,
        incidentId,
        sampleMode,
        actorEmail: req.authUser!.email,
      });

      const workspace = await buildBootstrapPayload(req.authUser!);
      res.json({ ...result, workspace });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'AI chat failed.';
      res.status(500).json({ error: msg });
    }
  });

  // Threat Intelligence Lookup (VirusTotal, AbuseIPDB, URLhaus, URLScan.io, NVD)
  app.post('/api/intel/lookup', requireAuth, async (req: AuthRequest, res) => {
    try {
      const body = req.body as Record<string, unknown>;
      const indicator = typeof body.indicator === 'string' ? body.indicator.trim() : '';
      const sampleMode = Boolean(body.sampleMode);
      const incidentId =
        typeof body.incidentId === 'number' ? body.incidentId : undefined;

      if (!indicator || indicator.length > 512) {
        res.status(400).json({ error: 'Please provide a valid indicator (IP, domain, URL, hash, or CVE).' });
        return;
      }

      const indicatorType =
        typeof body.indicatorType === 'string' && body.indicatorType
          ? (body.indicatorType as ReturnType<typeof detectIndicatorType>)
          : detectIndicatorType(indicator);

      const lookup = await lookupThreatIntelligence({
        indicatorValue: indicator,
        indicatorType,
        incidentId,
        sampleMode,
      });

      await writeAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.role,
        action: 'THREAT_INTEL_LOOKUP',
        resourceType: 'ThreatIndicator',
        resourceId: indicator,
        details: `Queried threat intelligence feeds (${lookup.results.map((r) => `${r.provider}:${r.providerStatus}`).join(', ')}).`,
      });

      const workspace = await buildBootstrapPayload(req.authUser!);
      res.json({ ...lookup, workspace });
    } catch (error) {
      console.error('Threat intel lookup error:', error);
      res.status(500).json({ error: 'Failed to run threat intelligence lookup.' });
    }
  });

  // Log Upload & Parsing (CSV, JSON, TXT/LOG)
  app.post('/api/logs/upload', requireAuth, async (req: AuthRequest, res) => {
    try {
      const body = req.body as Record<string, unknown>;
      const filename = typeof body.filename === 'string' ? body.filename.trim() : '';
      const content = typeof body.content === 'string' ? body.content : '';
      const sourceHint = typeof body.sourceHint === 'string' ? body.sourceHint : undefined;
      const incidentId = typeof body.incidentId === 'number' ? body.incidentId : undefined;

      if (!filename || !content) {
        res.status(400).json({ error: 'Filename and log content are required.' });
        return;
      }

      const result = await analyzeAndStoreLogs({
        filename,
        content,
        sourceHint,
        incidentId,
      });

      await writeAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.role,
        action: 'LOGS_UPLOADED',
        resourceType: 'SecurityEvents',
        resourceId: filename,
        details: `Parsed and stored ${result.insertedCount} security log events from ${filename}.`,
      });

      const workspace = await buildBootstrapPayload(req.authUser!);
      res.status(201).json({ ...result, workspace });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to parse uploaded log file.';
      res.status(400).json({ error: msg });
    }
  });

  // Event Correlation into Incident
  app.post('/api/logs/correlate', requireAuth, async (req: AuthRequest, res) => {
    try {
      const body = req.body as Record<string, unknown>;
      const eventIds = Array.isArray(body.eventIds)
        ? body.eventIds.filter((id): id is number => Number.isInteger(id))
        : [];
      const title =
        typeof body.title === 'string' && body.title.trim()
          ? body.title.trim()
          : 'Correlated Security Event Cluster';

      const result = await correlateEventsIntoIncident({
        eventIds,
        title,
        assignedAnalyst: req.authUser!.email,
      });

      await writeAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.role,
        action: 'EVENTS_CORRELATED',
        resourceType: 'Incident',
        resourceId: result.incident.incidentCode,
        details: `Correlated ${result.correlatedEventsCount} events into incident ${result.incident.incidentCode} (${result.correlationGroup}).`,
      });

      const workspace = await buildBootstrapPayload(req.authUser!);
      res.status(201).json({ ...result, workspace });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Correlation failed.';
      res.status(400).json({ error: msg });
    }
  });

  // Human Approval Center (Mandatory Human Control Gate)
  app.post('/api/approvals/:id/decide', requireAuth, async (req: AuthRequest, res) => {
    try {
      const approvalId = Number(req.params.id);
      if (!Number.isInteger(approvalId)) {
        res.status(400).json({ error: 'Invalid approval request ID.' });
        return;
      }

      const body = req.body as Record<string, unknown>;
      const decision = body.decision;
      const decisionNote =
        typeof body.decisionNote === 'string' ? body.decisionNote.trim().slice(0, 500) : '';

      if (decision !== 'Approved' && decision !== 'Rejected') {
        res.status(400).json({ error: 'Decision must be Approved or Rejected.' });
        return;
      }

      const rows = await db
        .select()
        .from(approvalRequests)
        .where(eq(approvalRequests.id, approvalId));
      const reqRow = rows[0];
      if (!reqRow || reqRow.status !== 'Pending') {
        res.status(404).json({ error: 'Pending approval request not found.' });
        return;
      }

      const actionResult =
        decision === 'Approved'
          ? `Safe Simulation Mode Executed: [${reqRow.actionType}] applied to ${reqRow.target} by ${req.authUser!.email}.`
          : `Rejected by ${req.authUser!.email}; no protective action executed.`;

      const updated = await db
        .update(approvalRequests)
        .set({
          status: decision,
          decidedBy: req.authUser!.email,
          decisionNote: decisionNote || `${decision} by ${req.authUser!.email}`,
          actionResult,
          decidedAt: new Date(),
        })
        .where(eq(approvalRequests.id, approvalId))
        .returning();

      // Update incident status based on remaining pending approvals
      const siblingApprovals = await db
        .select()
        .from(approvalRequests)
        .where(eq(approvalRequests.incidentId, reqRow.incidentId));
      const anyPending = siblingApprovals.some((a) => a.status === 'Pending');
      const anyApproved = siblingApprovals.some((a) => a.status === 'Approved');

      if (!anyPending && anyApproved) {
        await db
          .update(incidents)
          .set({ status: 'Contained', updatedAt: new Date() })
          .where(eq(incidents.id, reqRow.incidentId));
      }

      await writeAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.role,
        action: `APPROVAL_${decision.toUpperCase()}`,
        resourceType: 'ApprovalRequest',
        resourceId: reqRow.requestCode,
        details: `${decision} "${reqRow.proposedAction}" on ${reqRow.target}.`,
      });

      const workspace = await buildBootstrapPayload(req.authUser!);
      res.json({ approval: updated[0], workspace });
    } catch (error) {
      console.error('Approval decision error:', error);
      res.status(500).json({ error: 'Failed to process approval decision.' });
    }
  });

  // Manual Incident Report Generation
  app.post('/api/reports/generate/:incidentId', requireAuth, async (req: AuthRequest, res) => {
    try {
      const incidentId = Number(req.params.incidentId);
      if (!Number.isInteger(incidentId)) {
        res.status(400).json({ error: 'Invalid incident ID.' });
        return;
      }

      const incRows = await db.select().from(incidents).where(eq(incidents.id, incidentId));
      const inc = incRows[0];
      if (!inc) {
        res.status(404).json({ error: 'Incident not found.' });
        return;
      }

      const [evRows, mitreRows, aprRows, indRows, sessRows] = await Promise.all([
        db.select().from(securityEvents).where(eq(securityEvents.incidentId, incidentId)),
        db.select().from(mitreTechniques).where(eq(mitreTechniques.incidentId, incidentId)),
        db.select().from(approvalRequests).where(eq(approvalRequests.incidentId, incidentId)),
        db.select().from(threatIndicators).where(eq(threatIndicators.incidentId, incidentId)),
        db
          .select()
          .from(investigationSessions)
          .where(eq(investigationSessions.incidentId, incidentId))
          .orderBy(desc(investigationSessions.createdAt)),
      ]);

      const latestSess = sessRows[0];
      const reportCode = `RPT-${inc.incidentCode}-${Date.now().toString(36).slice(-4).toUpperCase()}`;

      const inserted = await db
        .insert(reports)
        .values({
          reportCode,
          incidentId: inc.id,
          sessionId: latestSess?.id ?? null,
          title: `Investigation Report: ${inc.title}`,
          executiveSummary:
            latestSess?.summary ||
            `Incident ${inc.incidentCode} (${inc.severity}) is currently in status "${inc.status}". ${evRows.length} correlated security events, ${indRows.length} indicators, and ${mitreRows.length} MITRE ATT&CK techniques have been recorded.`,
          incidentOverview: inc.description,
          riskScore:
            latestSess?.riskScore ||
            (inc.severity === 'Critical' ? 92 : inc.severity === 'High' ? 76 : 48),
          confidenceLevel:
            latestSess && latestSess.confidenceScore >= 80
              ? 'High'
              : latestSess && latestSess.confidenceScore >= 50
              ? 'Medium'
              : 'Evidence-Dependent',
          evidenceAndLimitations:
            'Report compiled strictly from verified PostgreSQL telemetry, threat intelligence records, and analyst approval history. Any unconfigured external threat feeds cannot verify absence of risk.',
          payload: {
            timeline: evRows.map((e) => ({
              timestamp: e.eventTimestamp,
              source: e.source,
              summary: e.summary,
            })),
            indicators: indRows,
            correlatedEvents: evRows,
            mitreMappings: mitreRows,
            approvalHistory: aprRows,
            recommendations:
              latestSess?.recommendations?.length
                ? latestSess.recommendations
                : [
                    'Review any pending containment requests in Approval Center.',
                    'Verify all external threat indicators with configured feeds.',
                  ],
          },
          generatedBy: req.authUser!.email,
        })
        .returning();

      await writeAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.role,
        action: 'REPORT_GENERATED',
        resourceType: 'Report',
        resourceId: reportCode,
        details: `Generated investigation report for ${inc.incidentCode}.`,
      });

      const workspace = await buildBootstrapPayload(req.authUser!);
      res.status(201).json({ report: inserted[0], workspace });
    } catch (error) {
      console.error('Report generation error:', error);
      res.status(500).json({ error: 'Failed to generate report.' });
    }
  });

  // MCP Integration Management (Admin-controlled permissions & tool discovery)
  app.patch('/api/mcp/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    try {
      const mcpId = Number(req.params.id);
      if (!Number.isInteger(mcpId)) {
        res.status(400).json({ error: 'Invalid MCP integration ID.' });
        return;
      }

      const existing = await db
        .select()
        .from(mcpIntegrations)
        .where(eq(mcpIntegrations.id, mcpId));
      if (existing.length === 0) {
        res.status(404).json({ error: 'MCP integration not found.' });
        return;
      }

      const body = req.body as Record<string, unknown>;
      const enabled =
        typeof body.enabled === 'boolean' ? body.enabled : existing[0].enabled;
      const tools = Array.isArray(body.tools)
        ? (body.tools as McpToolConfig[])
        : existing[0].tools;

      const updated = await db
        .update(mcpIntegrations)
        .set({
          enabled,
          status: enabled ? 'Connected' : 'Disabled',
          tools,
          lastCheckedAt: new Date(),
        })
        .where(eq(mcpIntegrations.id, mcpId))
        .returning();

      await writeAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.role,
        action: 'MCP_CONFIG_UPDATED',
        resourceType: 'MCPIntegration',
        resourceId: existing[0].serverKey,
        details: `Updated MCP server ${existing[0].name}: enabled=${enabled}.`,
      });

      const workspace = await buildBootstrapPayload(req.authUser!);
      res.json({ integration: updated[0], workspace });
    } catch (error) {
      console.error('Update MCP error:', error);
      res.status(500).json({ error: 'Failed to update MCP configuration.' });
    }
  });

  app.post('/api/mcp/test', requireAuth, async (req: AuthRequest, res) => {
    try {
      const body = req.body as Record<string, unknown>;
      const toolName = typeof body.toolName === 'string' ? body.toolName.trim() : '';
      const args =
        body.args && typeof body.args === 'object' && !Array.isArray(body.args)
          ? (body.args as Record<string, unknown>)
          : {};
      const sampleMode = Boolean(body.sampleMode);

      const allowedReadTools = new Set([
        'query_security_logs',
        'correlate_related_events',
        'lookup_threat_intel',
        'extract_indicators',
      ]);
      if (!allowedReadTools.has(toolName)) {
        res.status(400).json({
          error:
            'Interactive MCP testbench only permits read-only tools. Action-capable tools require the Investigation + Approval workflow.',
        });
        return;
      }

      const exec = await executeAgentTool(toolName, args, {
        actorEmail: req.authUser!.email,
        sampleMode,
      });

      const workspace = await buildBootstrapPayload(req.authUser!);
      res.json({ ...exec, workspace });
    } catch (error) {
      console.error('MCP test error:', error);
      res.status(500).json({ error: 'MCP tool test failed.' });
    }
  });

  // User Management (Admin only)
  app.get('/api/users', requireAuth, requireAdmin, async (_req: AuthRequest, res) => {
    try {
      const allUsers = await listUsersWithRoles();
      res.json({ users: allUsers });
    } catch (error) {
      console.error('List users error:', error);
      res.status(500).json({ error: 'Failed to fetch users.' });
    }
  });

  app.patch('/api/users/:id', requireAuth, requireAdmin, async (req: AuthRequest, res) => {
    try {
      const targetId = Number(req.params.id);
      if (!Number.isInteger(targetId)) {
        res.status(400).json({ error: 'Invalid user ID.' });
        return;
      }
      const body = req.body as Record<string, unknown>;
      const role =
        body.role === 'Admin' || body.role === 'Analyst' ? body.role : undefined;
      const isActive =
        typeof body.isActive === 'boolean' ? body.isActive : undefined;

      const updated = await updateUserRoleOrStatus(targetId, { role, isActive });
      if (!updated) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }

      await writeAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.role,
        action: 'USER_UPDATED',
        resourceType: 'User',
        resourceId: updated.email,
        details: `Updated user ${updated.email}: role=${updated.role}, isActive=${updated.isActive}.`,
      });

      const allUsers = await listUsersWithRoles();
      res.json({ user: updated, users: allUsers });
    } catch (error) {
      console.error('Update user error:', error);
      res.status(500).json({ error: 'Failed to update user.' });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ThreatLens AI listening on http://localhost:${PORT}`);
  });
}

startServer();
