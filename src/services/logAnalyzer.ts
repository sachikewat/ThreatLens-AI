import { eq, inArray } from 'drizzle-orm';
import { db } from '../db/index.ts';
import { incidents, securityEvents } from '../db/schema.ts';

export interface ParsedLogEntry {
  source: 'Auth' | 'Network' | 'Firewall' | 'Server';
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  srcIp: string | null;
  dstIp: string | null;
  host: string | null;
  username: string | null;
  eventType: string;
  summary: string;
  rawLog: string;
  eventTimestamp: Date;
}

const ALLOWED_EXTENSIONS = new Set(['.csv', '.json', '.txt', '.log']);
const MAX_UPLOAD_BYTES = 5 * 1024 * 1024;

export function validateLogUpload(filename: string, rawContent: string) {
  const lower = filename.toLowerCase().trim();
  const ext = lower.slice(lower.lastIndexOf('.'));
  if (!ALLOWED_EXTENSIONS.has(ext)) {
    throw new Error('Unsupported file type. Upload CSV, JSON, TXT, or LOG files.');
  }
  const byteSize = Buffer.byteLength(rawContent, 'utf8');
  if (byteSize === 0) {
    throw new Error('Uploaded log file is empty.');
  }
  if (byteSize > MAX_UPLOAD_BYTES) {
    throw new Error('Log file exceeds the 5 MB upload limit.');
  }
  return ext;
}

function inferSource(line: string, hint?: string): ParsedLogEntry['source'] {
  if (hint === 'Auth' || hint === 'Network' || hint === 'Firewall' || hint === 'Server') {
    return hint;
  }
  const l = line.toLowerCase();
  if (l.includes('sshd') || l.includes('okta') || l.includes('auth') || l.includes('login') || l.includes('failed password')) {
    return 'Auth';
  }
  if (l.includes('ngfw') || l.includes('firewall') || l.includes('iptables') || l.includes('deny') || l.includes('dport')) {
    return 'Firewall';
  }
  if (l.includes('dns') || l.includes('zeek') || l.includes('http') || l.includes('bytes_out') || l.includes('netflow')) {
    return 'Network';
  }
  return 'Server';
}

function inferSeverity(line: string): ParsedLogEntry['severity'] {
  const l = line.toLowerCase();
  if (l.includes('critical') || l.includes('cobalt') || l.includes('ransom') || l.includes('root') && l.includes('success')) {
    return 'Critical';
  }
  if (l.includes('fail') || l.includes('error') || l.includes('block') || l.includes('denied') || l.includes('alert') || l.includes('encoded')) {
    return 'High';
  }
  if (l.includes('warn') || l.includes('retry') || l.includes('403') || l.includes('401')) {
    return 'Medium';
  }
  return 'Low';
}

function extractFirstIp(text: string): string | null {
  const m = text.match(/\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/);
  return m ? m[0] : null;
}

function extractField(text: string, keys: string[]): string | null {
  for (const key of keys) {
    const regex = new RegExp(`${key}[=:]\\s*"?([^"\\s,]+)"?`, 'i');
    const match = text.match(regex);
    if (match) return match[1];
  }
  return null;
}

function parseTimestamp(text: string): Date {
  const isoMatch = text.match(/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?/);
  if (isoMatch) {
    const d = new Date(isoMatch[0]);
    if (!Number.isNaN(d.getTime())) return d;
  }
  return new Date();
}

export function parseRawLogContent(
  filename: string,
  content: string,
  sourceHint?: string
): ParsedLogEntry[] {
  const ext = validateLogUpload(filename, content);
  const entries: ParsedLogEntry[] = [];

  if (ext === '.json') {
    let parsed: unknown;
    try {
      parsed = JSON.parse(content);
    } catch {
      // Try NDJSON
      const lines = content.split(/\r?\n/).filter((l) => l.trim());
      parsed = lines.map((l) => JSON.parse(l));
    }
    const items = Array.isArray(parsed) ? parsed : [parsed];
    for (const item of items.slice(0, 500)) {
      const obj = item as Record<string, unknown>;
      const rawStr = JSON.stringify(obj);
      const tsVal = obj.timestamp || obj.time || obj.eventTimestamp || obj.date;
      const dt = tsVal ? new Date(String(tsVal)) : new Date();
      entries.push({
        source: inferSource(rawStr, String(obj.source || sourceHint || '')),
        severity:
          obj.severity === 'Critical' || obj.severity === 'High' || obj.severity === 'Medium' || obj.severity === 'Low'
            ? obj.severity
            : inferSeverity(rawStr),
        srcIp: obj.src_ip ? String(obj.src_ip) : obj.srcIp ? String(obj.srcIp) : extractFirstIp(rawStr),
        dstIp: obj.dst_ip ? String(obj.dst_ip) : obj.dstIp ? String(obj.dstIp) : null,
        host: obj.host ? String(obj.host) : obj.hostname ? String(obj.hostname) : null,
        username: obj.user ? String(obj.user) : obj.username ? String(obj.username) : null,
        eventType: String(obj.event || obj.eventType || obj.action || 'JSON_LOG_EVENT'),
        summary: String(obj.summary || obj.message || rawStr.slice(0, 140)),
        rawLog: rawStr,
        eventTimestamp: Number.isNaN(dt.getTime()) ? new Date() : dt,
      });
    }
    return entries;
  }

  if (ext === '.csv') {
    const lines = content.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.length < 2) {
      throw new Error('CSV log file must include a header row and at least one log row.');
    }
    const headers = lines[0].split(',').map((h) => h.trim().toLowerCase());
    for (const line of lines.slice(1, 501)) {
      const cols = line.split(',').map((c) => c.trim().replace(/^"|"$/g, ''));
      const rowMap: Record<string, string> = {};
      headers.forEach((h, i) => {
        rowMap[h] = cols[i] || '';
      });
      const tsStr = rowMap.timestamp || rowMap.time || rowMap.date || '';
      const dt = tsStr ? new Date(tsStr) : new Date();
      entries.push({
        source: inferSource(line, rowMap.source || sourceHint),
        severity:
          rowMap.severity === 'Critical' || rowMap.severity === 'High' || rowMap.severity === 'Medium' || rowMap.severity === 'Low'
            ? (rowMap.severity as ParsedLogEntry['severity'])
            : inferSeverity(line),
        srcIp: rowMap.src_ip || rowMap.srcip || rowMap.ip || extractFirstIp(line),
        dstIp: rowMap.dst_ip || rowMap.dstip || null,
        host: rowMap.host || rowMap.hostname || null,
        username: rowMap.user || rowMap.username || null,
        eventType: rowMap.event || rowMap.action || rowMap.event_type || 'CSV_LOG_EVENT',
        summary: rowMap.summary || rowMap.message || line.slice(0, 140),
        rawLog: line,
        eventTimestamp: Number.isNaN(dt.getTime()) ? new Date() : dt,
      });
    }
    return entries;
  }

  // .txt or .log
  const lines = content.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  for (const line of lines.slice(0, 500)) {
    const srcIp = extractField(line, ['src', 'src_ip', 'client_ip', 'ip']) || extractFirstIp(line);
    const dstIp = extractField(line, ['dst', 'dst_ip', 'dest_ip']);
    const host = extractField(line, ['host', 'hostname', 'node']);
    const username = extractField(line, ['user', 'username', 'account']);
    const eventType =
      extractField(line, ['event', 'action', 'outcome']) ||
      (line.toLowerCase().includes('failed password')
        ? 'AUTH_FAILURE'
        : line.toLowerCase().includes('accepted')
        ? 'AUTH_SUCCESS'
        : 'RAW_LOG_LINE');

    entries.push({
      source: inferSource(line, sourceHint),
      severity: inferSeverity(line),
      srcIp,
      dstIp,
      host,
      username,
      eventType,
      summary: line.slice(0, 150),
      rawLog: line,
      eventTimestamp: parseTimestamp(line),
    });
  }
  return entries;
}

export async function analyzeAndStoreLogs(params: {
  filename: string;
  content: string;
  sourceHint?: string;
  incidentId?: number;
}) {
  const parsed = parseRawLogContent(params.filename, params.content, params.sourceHint);
  const nowSuffix = Date.now().toString(36).toUpperCase();

  const inserted = await db
    .insert(securityEvents)
    .values(
      parsed.map((p, idx) => ({
        eventCode: `EVT-${nowSuffix}-${String(idx + 1).padStart(3, '0')}`,
        incidentId: params.incidentId ?? null,
        correlationGroup: null,
        source: p.source,
        severity: p.severity,
        srcIp: p.srcIp,
        dstIp: p.dstIp,
        host: p.host,
        username: p.username,
        eventType: p.eventType,
        summary: p.summary,
        rawLog: p.rawLog,
        isSample: false,
        eventTimestamp: p.eventTimestamp,
      }))
    )
    .returning();

  const detections = detectLogAnomalies(inserted);
  return { insertedCount: inserted.length, events: inserted, detections };
}

export function detectLogAnomalies(
  events: {
    id: number;
    eventCode: string;
    source: string;
    severity: string;
    srcIp: string | null;
    dstIp: string | null;
    host: string | null;
    username: string | null;
    eventType: string;
    summary: string;
    rawLog: string;
  }[]
) {
  const failedLoginsByIp = new Map<string, number>();
  const eventCountByIp = new Map<string, number>();
  const suspiciousPatterns: { eventCode: string; finding: string; severity: string }[] = [];

  for (const ev of events) {
    const raw = `${ev.eventType} ${ev.summary} ${ev.rawLog}`.toLowerCase();
    if (ev.srcIp) {
      eventCountByIp.set(ev.srcIp, (eventCountByIp.get(ev.srcIp) || 0) + 1);
    }
    if (
      raw.includes('fail') ||
      raw.includes('invalid_credentials') ||
      raw.includes('401') ||
      raw.includes('unauthorized')
    ) {
      const key = ev.srcIp || ev.username || 'unknown';
      failedLoginsByIp.set(key, (failedLoginsByIp.get(key) || 0) + 1);
    }
    if (
      raw.includes('powershell') ||
      raw.includes('docker.sock') ||
      raw.includes('lsass') ||
      raw.includes('txt') && raw.includes('dns') ||
      raw.includes('curl') && raw.includes('| sh')
    ) {
      suspiciousPatterns.push({
        eventCode: ev.eventCode,
        finding: `Suspicious execution/exfiltration pattern detected in ${ev.source} telemetry.`,
        severity: 'High',
      });
    }
  }

  const repeatedFailedLogins = Array.from(failedLoginsByIp.entries())
    .filter(([, count]) => count >= 3)
    .map(([actor, count]) => ({ actor, failedAttempts: count }));

  const unusualIpActivity = Array.from(eventCountByIp.entries())
    .filter(([, count]) => count >= 4)
    .map(([ip, eventCount]) => ({ ip, eventCount }));

  return {
    repeatedFailedLogins,
    unusualIpActivity,
    suspiciousPatterns,
  };
}

export async function correlateEventsIntoIncident(params: {
  eventIds: number[];
  title: string;
  assignedAnalyst: string;
}) {
  if (params.eventIds.length === 0) {
    throw new Error('Select at least one security event to correlate.');
  }

  const matched = await db
    .select()
    .from(securityEvents)
    .where(inArray(securityEvents.id, params.eventIds));

  if (matched.length === 0) {
    throw new Error('No matching security events found.');
  }

  const highestSeverity = matched.some((e) => e.severity === 'Critical')
    ? 'Critical'
    : matched.some((e) => e.severity === 'High')
    ? 'High'
    : matched.some((e) => e.severity === 'Medium')
    ? 'Medium'
    : 'Low';

  const sources = Array.from(new Set(matched.map((m) => m.source))).join(', ');
  const ips = Array.from(new Set(matched.map((m) => m.srcIp).filter(Boolean))).join(', ');
  const codeSuffix = Date.now().toString(36).toUpperCase();
  const correlationGroup = `CORR-${codeSuffix}`;

  const createdInc = await db
    .insert(incidents)
    .values({
      incidentCode: `INC-${codeSuffix}`,
      title: params.title.trim(),
      description: `Correlated ${matched.length} security events across ${sources}${ips ? ` involving IP(s): ${ips}` : ''}.`,
      severity: highestSeverity,
      status: 'Investigating',
      source: `Correlated (${sources})`,
      assignedAnalyst: params.assignedAnalyst,
      notes: [],
      isSample: matched.every((m) => m.isSample),
    })
    .returning();

  await db
    .update(securityEvents)
    .set({
      incidentId: createdInc[0].id,
      correlationGroup,
    })
    .where(inArray(securityEvents.id, params.eventIds));

  return {
    incident: createdInc[0],
    correlationGroup,
    correlatedEventsCount: matched.length,
  };
}
