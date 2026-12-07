import { eq } from 'drizzle-orm';
import { db } from './index.ts';
import {
  approvalRequests,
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
} from './schema.ts';
import { ensureDatabaseSchema } from './bootstrapSchema.ts';
import { ensureBaseRoles, writeAuditLog } from './users.ts';

const MITRE_CATALOG = [
  {
    techniqueId: 'T1110.003',
    techniqueName: 'Brute Force: Password Spraying',
    tactic: 'Credential Access',
    description:
      'Adversaries use a single or small list of commonly used passwords against many different accounts to avoid account lockouts.',
    detectionRecommendations:
      'Monitor authentication logs for multiple failed attempts across accounts from a single external IP or ASN within short intervals.',
  },
  {
    techniqueId: 'T1078',
    techniqueName: 'Valid Accounts',
    tactic: 'Initial Access',
    description:
      'Adversaries obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, or Privilege Escalation.',
    detectionRecommendations:
      'Correlate successful logins with impossible travel, unrecognized devices, or preceding failed login bursts.',
  },
  {
    techniqueId: 'T1059.001',
    techniqueName: 'Command and Scripting Interpreter: PowerShell',
    tactic: 'Execution',
    description:
      'Adversaries abuse PowerShell commands and scripts for execution, often using base64-encoded commands or hidden windows.',
    detectionRecommendations:
      'Enable PowerShell Script Block Logging (Event ID 4104) and alert on -EncodedCommand or suspicious parent processes like winword.exe.',
  },
  {
    techniqueId: 'T1071.001',
    techniqueName: 'Application Layer Protocol: Web Protocols',
    tactic: 'Command and Control',
    description:
      'Adversaries communicate using application layer protocols (HTTP/HTTPS) to avoid detection by blending in with existing network traffic.',
    detectionRecommendations:
      'Inspect outbound TLS JA3 fingerprints, periodic beaconing intervals, and connections to uncategorized or newly registered domains.',
  },
  {
    techniqueId: 'T1048.003',
    techniqueName: 'Exfiltration Over Alternative Protocol: DNS',
    tactic: 'Exfiltration',
    description:
      'Adversaries steal data by encoding payloads into DNS subdomain queries (TXT/A/AAAA) sent to attacker-controlled nameservers.',
    detectionRecommendations:
      'Monitor DNS logs for high subdomain Shannon entropy, elevated TXT record volume, and direct UDP/53 bypasses.',
  },
  {
    techniqueId: 'T1021.002',
    techniqueName: 'Remote Services: SMB/Windows Admin Shares',
    tactic: 'Lateral Movement',
    description:
      'Adversaries use Valid Accounts to interact with a remote network share using Server Message Block (SMB) to move laterally.',
    detectionRecommendations:
      'Alert on lateral SMB (port 445) connections originating from user workstations toward domain controllers or ERP servers.',
  },
  {
    techniqueId: 'T1190',
    techniqueName: 'Exploit Public-Facing Application',
    tactic: 'Initial Access',
    description:
      'Adversaries take advantage of weaknesses in Internet-facing software, APIs, or misconfigured endpoints to gain initial entry.',
    detectionRecommendations:
      'Audit WAF and ingress logs for path traversal, debug endpoint probes, and anomalous 200/500 responses.',
  },
  {
    techniqueId: 'T1611',
    techniqueName: 'Escape to Host',
    tactic: 'Privilege Escalation',
    description:
      'Adversaries break out of a container or virtualized environment to gain execution on the underlying host OS.',
    detectionRecommendations:
      'Use Falco or runtime admission controllers to block privileged pods and sensitive hostPath mounts like /var/run/docker.sock.',
  },
  {
    techniqueId: 'T1528',
    techniqueName: 'Steal Application Access Token',
    tactic: 'Credential Access',
    description:
      'Adversaries steal application access tokens or trick users into granting malicious OAuth permissions.',
    detectionRecommendations:
      'Review cloud IdP audit logs for unverified OAuth app consent grants requesting Mail.ReadWrite or Files.Read.All.',
  },
  {
    techniqueId: 'T1003.001',
    techniqueName: 'OS Credential Dumping: LSASS Memory',
    tactic: 'Credential Access',
    description:
      'Adversaries attempt to access credential material stored in the process memory of the Local Security Authority Subsystem Service (LSASS).',
    detectionRecommendations:
      'Monitor EDR telemetry for non-system processes requesting PROCESS_VM_READ handles on lsass.exe.',
  },
];

const DEFAULT_MCP_SERVERS = [
  {
    serverKey: 'siem-logs-mcp',
    name: 'SIEM-Logs-MCP',
    transport: 'streamable-http',
    endpoint: 'mcp://siem-logs.internal:8443/v1',
    description:
      'Queries security events stored in PostgreSQL and correlates multi-source telemetry across Auth, Firewall, Network, and Server logs.',
    permissionMode: 'read_only',
    status: 'Connected',
    enabled: true,
    tools: [
      {
        name: 'query_security_logs',
        description: 'Search stored security events by IP, hostname, username, or keyword.',
        permission: 'read_only' as const,
        enabled: true,
        parametersSchema: {
          type: 'object',
          properties: { query: { type: 'string' }, source: { type: 'string' } },
        },
      },
      {
        name: 'correlate_related_events',
        description: 'Correlate events sharing IPs, hosts, or users into an attack timeline.',
        permission: 'read_only' as const,
        enabled: true,
        parametersSchema: {
          type: 'object',
          properties: { entity: { type: 'string' }, incidentCode: { type: 'string' } },
        },
      },
    ],
  },
  {
    serverKey: 'threat-intel-mcp',
    name: 'ThreatIntel-MCP',
    transport: 'streamable-http',
    endpoint: 'mcp://threat-intel.internal:8444/v1',
    description:
      'Enriches IPs, domains, URLs, file hashes, and CVEs using VirusTotal, AbuseIPDB, URLhaus, URLScan.io, and NVD APIs.',
    permissionMode: 'read_only',
    status: 'Connected',
    enabled: true,
    tools: [
      {
        name: 'lookup_threat_intel',
        description: 'Query configured threat intelligence feeds for an indicator.',
        permission: 'read_only' as const,
        enabled: true,
        parametersSchema: {
          type: 'object',
          properties: { indicator: { type: 'string' }, indicatorType: { type: 'string' } },
        },
      },
    ],
  },
  {
    serverKey: 'mitre-attack-mcp',
    name: 'MITRE-ATT&CK-MCP',
    transport: 'stdio',
    endpoint: 'stdio://mitre-enterprise-attack',
    description:
      'Maps verified adversary behaviors to MITRE ATT&CK techniques backed by observed telemetry evidence.',
    permissionMode: 'read_only',
    status: 'Connected',
    enabled: true,
    tools: [
      {
        name: 'map_mitre_attack',
        description: 'Associate evidence-backed MITRE ATT&CK techniques with an incident.',
        permission: 'read_only' as const,
        enabled: true,
        parametersSchema: {
          type: 'object',
          properties: { mappings: { type: 'array' } },
        },
      },
    ],
  },
  {
    serverKey: 'response-control-mcp',
    name: 'Response-Control-MCP',
    transport: 'streamable-http',
    endpoint: 'mcp://soar-containment.internal:8445/v1',
    description:
      'Stages protective containment recommendations (block IP/domain, disable account, isolate endpoint, quarantine file). Strictly requires human approval.',
    permissionMode: 'action_capable',
    status: 'Connected',
    enabled: true,
    tools: [
      {
        name: 'recommend_protective_action',
        description: 'Create a Pending human approval request for a protective containment action.',
        permission: 'action_capable' as const,
        enabled: true,
        parametersSchema: {
          type: 'object',
          properties: {
            actionType: { type: 'string' },
            proposedAction: { type: 'string' },
            target: { type: 'string' },
            reason: { type: 'string' },
            expectedImpact: { type: 'string' },
          },
        },
      },
    ],
  },
];

export async function ensureSystemSeeds() {
  try {
    await ensureDatabaseSchema();
    await ensureBaseRoles();

    const existingMcp = await db.select().from(mcpIntegrations);
    if (existingMcp.length === 0) {
      await db.insert(mcpIntegrations).values(DEFAULT_MCP_SERVERS).onConflictDoNothing();
    }

    const existingMitre = await db
      .select()
      .from(mitreTechniques)
      .where(eq(mitreTechniques.isCatalogSeed, true));
    if (existingMitre.length === 0) {
      await db.insert(mitreTechniques).values(
        MITRE_CATALOG.map((m) => ({
          ...m,
          isCatalogSeed: true,
          confidence: 'Catalog Reference',
        }))
      );
    }
  } catch (error) {
    console.error('Failed to ensure system seeds:', error);
    throw new Error('Failed to initialize ThreatLens AI baseline data.', { cause: error });
  }
}

export async function seedDemoDataset(actorEmail: string) {
  try {
    await ensureSystemSeeds();

    // Check if demo alerts already exist
    const existingDemoAlerts = await db
      .select()
      .from(securityAlerts)
      .where(eq(securityAlerts.isDemo, true));
    if (existingDemoAlerts.length > 0) {
      return { seeded: false, message: 'Sample demo dataset is already loaded.' };
    }

    const insertedAlerts = await db
      .insert(securityAlerts)
      .values([
        {
          alertCode: 'ALT-DEMO-901',
          title: '[DEMO] Encoded PowerShell C2 Beacon After VPN Credential Stuffing',
          description:
            'Sample incident: 185.220.101.47 executed 42 failed VPN logins for m.vance@corp.internal before MFA push approval and Cobalt Strike HTTPS beaconing from WKSTN-FIN-019.',
          severity: 'Critical',
          status: 'Investigating',
          source: 'CrowdStrike EDR + Okta SIEM (Demo)',
          sourceIp: '185.220.101.47',
          targetHost: 'WKSTN-FIN-019',
          affectedUser: 'm.vance@corp.internal',
          rawPayload:
            '{"demo":true,"src_ip":"185.220.101.47","host":"WKSTN-FIN-019","user":"m.vance@corp.internal","cmd":"powershell.exe -NoP -W Hidden -Enc SQBFAFg..."}',
          isDemo: true,
          detectedAt: new Date(Date.now() - 1000 * 60 * 50),
        },
        {
          alertCode: 'ALT-DEMO-902',
          title: '[DEMO] High-Entropy DNS TXT Tunneling From Production Database',
          description:
            'Sample incident: SRV-DB-PROD-04 archived customer_ledger.sql and issued 1,840 high-entropy DNS TXT queries to c2-updates.cdn-edge-dns.net (45.155.205.91).',
          severity: 'High',
          status: 'Pending Approval',
          source: 'Zeek DNS + Palo Alto NGFW (Demo)',
          sourceIp: '45.155.205.91',
          targetHost: 'SRV-DB-PROD-04',
          affectedUser: 'svc_backup_agent',
          rawPayload:
            '{"demo":true,"host":"SRV-DB-PROD-04","domain":"c2-updates.cdn-edge-dns.net","dst_ip":"45.155.205.91","qtype":"TXT","count":1840}',
          isDemo: true,
          detectedAt: new Date(Date.now() - 1000 * 60 * 140),
        },
        {
          alertCode: 'ALT-DEMO-903',
          title: '[DEMO] Kubernetes API Enumeration & Privileged HostPath Mount Attempt',
          description:
            'Sample incident: External IP 194.26.135.88 exploited /api/v1/debug/env on checkout-api and attempted to mount /var/run/docker.sock on K8S-NODE-PROD-07.',
          severity: 'High',
          status: 'New',
          source: 'Falco + K8s Audit (Demo)',
          sourceIp: '194.26.135.88',
          targetHost: 'K8S-NODE-PROD-07',
          affectedUser: 'system:serviceaccount:payments:checkout-api',
          rawPayload:
            '{"demo":true,"src_ip":"194.26.135.88","node":"K8S-NODE-PROD-07","cve":"CVE-2024-21626","mount":"/var/run/docker.sock"}',
          isDemo: true,
          detectedAt: new Date(Date.now() - 1000 * 60 * 240),
        },
        {
          alertCode: 'ALT-DEMO-904',
          title: '[DEMO] Impossible Travel & Unverified OAuth App Consent Grant',
          description:
            'Sample incident: elena.rostova@corp.internal logged in from 91.219.236.174 (Bucharest) 11 minutes after San Francisco session and granted Mail.ReadWrite to an unverified OAuth app.',
          severity: 'Medium',
          status: 'Contained',
          source: 'Entra ID Protection (Demo)',
          sourceIp: '91.219.236.174',
          targetHost: 'CLOUD-M365-TENANT',
          affectedUser: 'elena.rostova@corp.internal',
          rawPayload:
            '{"demo":true,"src_ip":"91.219.236.174","user":"elena.rostova@corp.internal","scopes":["Mail.ReadWrite","Files.Read.All"]}',
          isDemo: true,
          detectedAt: new Date(Date.now() - 1000 * 60 * 420),
        },
      ])
      .returning();

    const insertedIncidents = await db
      .insert(incidents)
      .values(
        insertedAlerts.map((a, idx) => ({
          incidentCode: `INC-DEMO-${901 + idx}`,
          alertId: a.id,
          title: a.title,
          description: a.description,
          severity: a.severity,
          status: a.status,
          source: a.source,
          assignedAnalyst: idx === 3 ? actorEmail : 'Unassigned',
          notes:
            idx === 3
              ? [
                  {
                    id: 'note-demo-1',
                    author: actorEmail,
                    content: '[DEMO] Session revoked and OAuth app consent removed after analyst verification.',
                    createdAt: new Date().toISOString(),
                  },
                ]
              : [],
          isDemo: true,
          createdAt: a.detectedAt,
          updatedAt: new Date(),
        }))
      )
      .returning();

    const inc1 = insertedIncidents[0];
    const inc2 = insertedIncidents[1];
    const inc3 = insertedIncidents[2];
    const inc4 = insertedIncidents[3];

    await db.insert(securityEvents).values([
      {
        eventCode: 'EVT-DEMO-01',
        incidentId: inc1.id,
        correlationGroup: 'CORR-DEMO-901',
        source: 'Auth',
        severity: 'Medium',
        srcIp: '185.220.101.47',
        dstIp: '10.20.1.10',
        host: 'VPN-GW-01',
        username: 'm.vance@corp.internal',
        eventType: 'AUTH_FAILURE_BURST',
        summary: '[DEMO] 42 failed VPN password attempts against m.vance@corp.internal from 185.220.101.47',
        rawLog: '2026-12-06T20:06:12Z okta-vpn src=185.220.101.47 user=m.vance@corp.internal outcome=FAILURE count=42',
        isDemo: true,
        eventTimestamp: new Date(Date.now() - 1000 * 60 * 55),
      },
      {
        eventCode: 'EVT-DEMO-02',
        incidentId: inc1.id,
        correlationGroup: 'CORR-DEMO-901',
        source: 'Auth',
        severity: 'High',
        srcIp: '185.220.101.47',
        dstIp: '10.20.1.10',
        host: 'VPN-GW-01',
        username: 'm.vance@corp.internal',
        eventType: 'MFA_PUSH_APPROVED',
        summary: '[DEMO] VPN login succeeded after 6 rapid MFA push prompts',
        rawLog: '2026-12-06T20:10:04Z okta-vpn src=185.220.101.47 user=m.vance@corp.internal outcome=SUCCESS mfa_prompts=6',
        isDemo: true,
        eventTimestamp: new Date(Date.now() - 1000 * 60 * 52),
      },
      {
        eventCode: 'EVT-DEMO-03',
        incidentId: inc1.id,
        correlationGroup: 'CORR-DEMO-901',
        source: 'Firewall',
        severity: 'Critical',
        srcIp: '10.20.4.119',
        dstIp: '185.220.101.47',
        host: 'WKSTN-FIN-019',
        username: 'm.vance@corp.internal',
        eventType: 'OUTBOUND_C2_BEACON',
        summary: '[DEMO] Periodic HTTPS beacon to 185.220.101.47:443 matching Cobalt Strike JA3',
        rawLog: '2026-12-06T20:13:45Z pan-ngfw action=ALLOW src=10.20.4.119 dst=185.220.101.47 dport=443 bytes_out=48210',
        isDemo: true,
        eventTimestamp: new Date(Date.now() - 1000 * 60 * 49),
      },
      {
        eventCode: 'EVT-DEMO-04',
        incidentId: inc2.id,
        correlationGroup: 'CORR-DEMO-902',
        source: 'Network',
        severity: 'High',
        srcIp: '10.40.10.40',
        dstIp: '45.155.205.91',
        host: 'SRV-DB-PROD-04',
        username: 'svc_backup_agent',
        eventType: 'DNS_TXT_EXFILTRATION',
        summary: '[DEMO] 1,840 high-entropy TXT DNS queries sent to 45.155.205.91 (c2-updates.cdn-edge-dns.net)',
        rawLog: '2026-12-06T19:44:22Z zeek-dns src=10.40.10.40 query=mzxw6yt.c2-updates.cdn-edge-dns.net qtype=TXT ns=45.155.205.91',
        isDemo: true,
        eventTimestamp: new Date(Date.now() - 1000 * 60 * 140),
      },
      {
        eventCode: 'EVT-DEMO-05',
        incidentId: inc3.id,
        correlationGroup: 'CORR-DEMO-903',
        source: 'Server',
        severity: 'High',
        srcIp: '194.26.135.88',
        dstIp: '10.50.0.7',
        host: 'K8S-NODE-PROD-07',
        username: 'checkout-api',
        eventType: 'PRIVILEGED_CONTAINER_ATTEMPT',
        summary: '[DEMO] Attempted privileged pod mount of /var/run/docker.sock from 194.26.135.88',
        rawLog: '2026-12-06T18:52:40Z falco node=K8S-NODE-PROD-07 src=194.26.135.88 privileged=true mount=/var/run/docker.sock',
        isDemo: true,
        eventTimestamp: new Date(Date.now() - 1000 * 60 * 240),
      },
      {
        eventCode: 'EVT-DEMO-06',
        incidentId: inc4.id,
        correlationGroup: 'CORR-DEMO-904',
        source: 'Auth',
        severity: 'Medium',
        srcIp: '91.219.236.174',
        dstIp: '10.10.0.1',
        host: 'CLOUD-M365-TENANT',
        username: 'elena.rostova@corp.internal',
        eventType: 'IMPOSSIBLE_TRAVEL_OAUTH',
        summary: '[DEMO] Session from Bucharest (91.219.236.174) granted Mail.ReadWrite OAuth consent',
        rawLog: '2026-12-06T17:30:10Z entra-id src=91.219.236.174 user=elena.rostova@corp.internal app="DocuSign Viewer Sync"',
        isDemo: true,
        eventTimestamp: new Date(Date.now() - 1000 * 60 * 420),
      },
    ]);

    const demoIndicators = await db
      .insert(threatIndicators)
      .values([
        {
          indicatorValue: '185.220.101.47',
          indicatorType: 'ip',
          incidentId: inc1.id,
          riskLevel: 'Critical',
          isDemo: true,
        },
        {
          indicatorValue: '45.155.205.91',
          indicatorType: 'ip',
          incidentId: inc2.id,
          riskLevel: 'High',
          isDemo: true,
        },
        {
          indicatorValue: 'c2-updates.cdn-edge-dns.net',
          indicatorType: 'domain',
          incidentId: inc2.id,
          riskLevel: 'High',
          isDemo: true,
        },
      ])
      .onConflictDoNothing()
      .returning();

    if (demoIndicators.length > 0) {
      await db.insert(threatIntelligenceResults).values(
        demoIndicators.map((ind) => ({
          indicatorId: ind.id,
          provider: 'Demo Sample Feed',
          providerStatus: 'ok',
          riskLevel: ind.riskLevel,
          abuseScore: ind.indicatorValue === '185.220.101.47' ? 98 : 92,
          country: ind.indicatorValue === '185.220.101.47' ? 'Germany' : 'Netherlands',
          asn: ind.indicatorValue === '185.220.101.47' ? 'AS205100' : 'AS209588',
          reputationSummary:
            '[DEMO SAMPLE] Known malicious C2 / exfiltration relay observed in simulated threat feeds.',
          evidence: {
            sampleMode: true,
            categories: ['C2 Infrastructure', 'Relay'],
            openPorts: [443, 53],
          },
          conclusion: '[DEMO SAMPLE] High-risk indicator recommended for human-approved firewall block.',
          isDemo: true,
        }))
      );
    }

    await db.insert(approvalRequests).values([
      {
        requestCode: 'APR-DEMO-001',
        incidentId: inc2.id,
        proposedAction: 'Block DNS Exfiltration IP 45.155.205.91 at Perimeter Firewall',
        actionType: 'block_ip',
        target: '45.155.205.91',
        reason: '[DEMO] SRV-DB-PROD-04 sent 1,840 high-entropy TXT DNS queries to this external nameserver.',
        supportingEvidence: 'EVT-DEMO-04 (Zeek DNS TXT tunnel alert)',
        riskLevel: 'High',
        expectedImpact: 'Drops outbound UDP/TCP 53 and 443 traffic to 45.155.205.91 only.',
        status: 'Pending',
      },
      {
        requestCode: 'APR-DEMO-002',
        incidentId: inc4.id,
        proposedAction: 'Disable Compromised Session for elena.rostova@corp.internal',
        actionType: 'disable_account',
        target: 'elena.rostova@corp.internal',
        reason: '[DEMO] Impossible travel login from 91.219.236.174 followed by unauthorized OAuth consent.',
        supportingEvidence: 'EVT-DEMO-06 (Entra ID impossible travel)',
        riskLevel: 'Medium',
        expectedImpact: 'Forces immediate sign-out and MFA reset for the affected account.',
        status: 'Approved',
        decidedBy: actorEmail,
        decisionNote: '[DEMO] Approved during demo walkthrough.',
        actionResult: 'Simulated: Active Entra ID refresh tokens invalidated.',
        decidedAt: new Date(),
      },
    ]);

    await writeAuditLog({
      actorEmail,
      actorRole: 'Admin',
      action: 'DEMO_DATASET_LOADED',
      resourceType: 'Workspace',
      resourceId: 'DEMO',
      details: 'Loaded clearly labelled sample alerts, events, indicators, and approval requests.',
    });

    return { seeded: true, message: 'Sample demo dataset loaded.' };
  } catch (error) {
    console.error('Failed to seed demo dataset:', error);
    throw new Error('Failed to load demo dataset.', { cause: error });
  }
}

export async function clearDemoDataset(actorEmail: string) {
  try {
    const demoIncidents = await db
      .select()
      .from(incidents)
      .where(eq(incidents.isDemo, true));
    const demoIncIds = demoIncidents.map((i) => i.id);

    for (const incId of demoIncIds) {
      await db.delete(approvalRequests).where(eq(approvalRequests.incidentId, incId));
      await db.delete(reports).where(eq(reports.incidentId, incId));
      await db.delete(mitreTechniques).where(eq(mitreTechniques.incidentId, incId));

      const sessList = await db
        .select()
        .from(investigationSessions)
        .where(eq(investigationSessions.incidentId, incId));
      for (const s of sessList) {
        await db
          .delete(investigationEvidence)
          .where(eq(investigationEvidence.sessionId, s.id));
      }
      await db
        .delete(investigationSessions)
        .where(eq(investigationSessions.incidentId, incId));
    }

    await db.delete(securityEvents).where(eq(securityEvents.isDemo, true));

    const demoInds = await db
      .select()
      .from(threatIndicators)
      .where(eq(threatIndicators.isDemo, true));
    for (const ind of demoInds) {
      await db
        .delete(threatIntelligenceResults)
        .where(eq(threatIntelligenceResults.indicatorId, ind.id));
    }
    await db.delete(threatIndicators).where(eq(threatIndicators.isDemo, true));
    await db.delete(incidents).where(eq(incidents.isDemo, true));
    await db.delete(securityAlerts).where(eq(securityAlerts.isDemo, true));

    await writeAuditLog({
      actorEmail,
      actorRole: 'Admin',
      action: 'DEMO_DATASET_CLEARED',
      resourceType: 'Workspace',
      resourceId: 'DEMO',
      details: 'Cleared all sample demo records from PostgreSQL.',
    });

    return { cleared: true };
  } catch (error) {
    console.error('Failed to clear demo dataset:', error);
    throw new Error('Failed to clear demo dataset.', { cause: error });
  }
}
