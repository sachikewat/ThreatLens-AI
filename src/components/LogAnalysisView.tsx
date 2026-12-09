import React, { useMemo, useState } from 'react';
import { FileText, Loader2, Search, ShieldAlert, Upload } from 'lucide-react';
import { WorkspaceBootstrapResponse } from '../types/threatlens';
import { SeverityIndicator } from './StatusBadges';

interface LogUploadDetections {
  repeatedFailedLogins: { actor: string; failedAttempts: number }[];
  unusualIpActivity: { ip: string; eventCount: number }[];
  suspiciousPatterns: { eventCode: string; finding: string; severity: string }[];
}

interface LogAnalysisViewProps {
  workspace: WorkspaceBootstrapResponse;
  onUploadLogs: (payload: {
    filename: string;
    content: string;
    sourceHint?: string;
    incidentId?: number;
  }) => Promise<{ insertedCount: number; detections: LogUploadDetections }>;
  onNavigateCorrelation: () => void;
}

const SAMPLE_LOG_SNIPPET = `2026-12-06T08:11:02Z sshd[4412] Failed password for root from 185.220.101.47 port 51204 ssh2 host=edge-gateway-01
2026-12-06T08:11:09Z sshd[4412] Failed password for root from 185.220.101.47 port 51212 ssh2 host=edge-gateway-01
2026-12-06T08:11:15Z sshd[4412] Failed password for admin from 185.220.101.47 port 51220 ssh2 host=edge-gateway-01
2026-12-06T08:11:44Z sshd[4412] Accepted publickey for ops-svc from 185.220.101.47 port 51299 ssh2 host=edge-gateway-01
2026-12-06T08:12:18Z edr-agent host=edge-gateway-01 user=ops-svc powershell -EncodedCommand UwB0AGEAcgB0AC0AUAByAG8AYwBlAHMAcwA=
2026-12-06T08:13:05Z ngfw src_ip=10.14.8.22 dst_ip=45.155.205.91 dport=53 action=ALLOW dns TXT query c2-updates.cdn-edge-dns.net`;

export function LogAnalysisView({
  workspace,
  onUploadLogs,
  onNavigateCorrelation,
}: LogAnalysisViewProps) {
  const [filename, setFilename] = useState('security_events.log');
  const [content, setContent] = useState('');
  const [sourceHint, setSourceHint] = useState('');
  const [incidentId, setIncidentId] = useState('');
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [uploadSummary, setUploadSummary] = useState<{
    insertedCount: number;
    detections: LogUploadDetections;
  } | null>(null);

  const [search, setSearch] = useState('');
  const [sourceFilter, setSourceFilter] = useState('all');

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    if (file.size > 5 * 1024 * 1024) {
      setError('File exceeds the 5 MB upload limit.');
      return;
    }
    const lower = file.name.toLowerCase();
    if (!['.csv', '.json', '.txt', '.log'].some((ext) => lower.endsWith(ext))) {
      setError('Unsupported file format. Upload .csv, .json, .txt, or .log files.');
      return;
    }
    setFilename(file.name);
    const text = await file.text();
    setContent(text);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!filename.trim() || !content.trim()) {
      setError('Select a log file or paste raw logs before analyzing.');
      return;
    }
    setUploading(true);
    try {
      const res = await onUploadLogs({
        filename: filename.trim(),
        content,
        sourceHint: sourceHint || undefined,
        incidentId: incidentId ? Number(incidentId) : undefined,
      });
      setUploadSummary(res);
      setContent('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Log parsing failed.');
    } finally {
      setUploading(false);
    }
  };

  const liveAnomalies = useMemo(() => {
    const failedByActor = new Map<string, number>();
    const countsByIp = new Map<string, number>();
    const suspicious: string[] = [];

    for (const ev of workspace.events) {
      const text = `${ev.eventType} ${ev.summary} ${ev.rawLog}`.toLowerCase();
      if (ev.srcIp) {
        countsByIp.set(ev.srcIp, (countsByIp.get(ev.srcIp) || 0) + 1);
      }
      if (
        text.includes('fail') ||
        text.includes('invalid') ||
        text.includes('unauthorized') ||
        text.includes('401')
      ) {
        const actor = ev.srcIp || ev.username || 'unknown';
        failedByActor.set(actor, (failedByActor.get(actor) || 0) + 1);
      }
      if (
        text.includes('powershell') ||
        text.includes('docker.sock') ||
        text.includes('lsass') ||
        (text.includes('txt') && text.includes('dns'))
      ) {
        suspicious.push(`${ev.eventCode}: ${ev.summary}`);
      }
    }

    return {
      repeatedFailedLogins: Array.from(failedByActor.entries()).filter(([, c]) => c >= 2),
      unusualIps: Array.from(countsByIp.entries()).filter(([, c]) => c >= 2),
      suspicious,
    };
  }, [workspace.events]);

  const filteredEvents = useMemo(() => {
    const q = search.toLowerCase().trim();
    return workspace.events.filter((ev) => {
      if (sourceFilter !== 'all' && ev.source !== sourceFilter) return false;
      if (!q) return true;
      return (
        ev.eventCode.toLowerCase().includes(q) ||
        ev.summary.toLowerCase().includes(q) ||
        (ev.srcIp || '').toLowerCase().includes(q) ||
        (ev.host || '').toLowerCase().includes(q) ||
        (ev.username || '').toLowerCase().includes(q)
      );
    });
  }, [workspace.events, search, sourceFilter]);

  return (
    <div className="space-y-5">
      {/* Upload & Parser Card */}
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
              Security Log Analysis & Ingestion
            </h1>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Upload CSV, JSON, TXT, or LOG files (max 5 MB). Original records, timestamps, and sources are preserved in PostgreSQL for correlation and anomaly detection.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                setFilename('edge_auth_and_dns.log');
                setContent(SAMPLE_LOG_SNIPPET);
              }}
              className="px-3 py-1.5 text-xs bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-lg transition-colors"
            >
              Load Sample Log Text
            </button>
            <button
              type="button"
              onClick={onNavigateCorrelation}
              className="px-3 py-1.5 text-xs font-medium text-blue-700 dark:text-sky-300 bg-blue-50 dark:bg-sky-500/15 hover:bg-blue-100 dark:hover:bg-sky-500/25 border border-blue-200 dark:border-sky-500/30 rounded-lg transition-colors"
            >
              Correlate Events →
            </button>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
            <label className="md:col-span-4 flex items-center gap-2.5 px-3.5 py-2 bg-slate-50 dark:bg-slate-900/70 border border-dashed border-slate-300 dark:border-slate-700 hover:border-blue-500 rounded-lg cursor-pointer text-xs text-slate-700 dark:text-slate-300">
              <Upload className="w-4 h-4 text-blue-600 dark:text-sky-400 shrink-0" />
              <span className="truncate">{filename || 'Choose CSV / JSON / TXT / LOG file'}</span>
              <input
                type="file"
                accept=".csv,.json,.txt,.log"
                onChange={handleFileChange}
                className="hidden"
              />
            </label>

            <select
              value={sourceHint}
              onChange={(e) => setSourceHint(e.target.value)}
              aria-label="Log source override"
              className="md:col-span-3 px-3 py-2 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-800 dark:text-slate-200"
            >
              <option value="">Auto-detect Source (Auth/Net/FW/Server)</option>
              <option value="Auth">Authentication Logs</option>
              <option value="Network">Network Activity Logs</option>
              <option value="Firewall">Firewall Logs</option>
              <option value="Server">Server Logs</option>
            </select>

            <select
              value={incidentId}
              onChange={(e) => setIncidentId(e.target.value)}
              aria-label="Attach logs to incident"
              className="md:col-span-3 px-3 py-2 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-800 dark:text-slate-200"
            >
              <option value="">Store Unassigned (For Correlation)</option>
              {workspace.incidents.map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.incidentCode} · {inc.title.slice(0, 28)}
                </option>
              ))}
            </select>

            <button
              type="submit"
              disabled={uploading}
              className="md:col-span-2 inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded-lg transition-colors"
            >
              {uploading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <FileText className="w-3.5 h-3.5" />}
              <span>{uploading ? 'Parsing...' : 'Ingest & Parse'}</span>
            </button>
          </div>

          <textarea
            rows={4}
            value={content}
            onChange={(e) => setContent(e.target.value)}
            placeholder="Paste CSV, JSON, or raw syslog/firewall/auth lines here or select a file above..."
            className="w-full px-3.5 py-2.5 text-xs font-mono bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-blue-600"
          />

          {error && (
            <div className="p-3 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-lg text-xs text-red-800 dark:text-red-300">
              {error}
            </div>
          )}

          {uploadSummary && (
            <div className="p-3.5 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800 rounded-lg text-xs text-emerald-900 dark:text-emerald-300 space-y-1">
              <div className="font-semibold">
                Parsed and stored {uploadSummary.insertedCount} security log events.
              </div>
              <div className="text-emerald-800 dark:text-emerald-400">
                Repeated failed logins: {uploadSummary.detections.repeatedFailedLogins.length} · Unusual IP clusters: {uploadSummary.detections.unusualIpActivity.length} · Suspicious patterns: {uploadSummary.detections.suspiciousPatterns.length}
              </div>
            </div>
          )}
        </form>
      </div>

      {/* Anomaly Detection Summary */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-4 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-900 dark:text-slate-100">
              Repeated Failed Logins
            </span>
            <span className="font-mono tabular-nums font-semibold text-amber-700 dark:text-amber-400">
              {liveAnomalies.repeatedFailedLogins.length}
            </span>
          </div>
          {liveAnomalies.repeatedFailedLogins.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              No repeated authentication failures detected.
            </p>
          ) : (
            <ul className="space-y-1 text-xs font-mono text-slate-700 dark:text-slate-300">
              {liveAnomalies.repeatedFailedLogins.slice(0, 4).map(([actor, cnt]) => (
                <li key={actor} className="flex justify-between">
                  <span className="truncate">{actor}</span>
                  <span className="text-amber-700 dark:text-amber-400 font-medium">
                    {cnt} attempts
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-4 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-900 dark:text-slate-100">
              High-Volume / Unusual IPs
            </span>
            <span className="font-mono tabular-nums font-semibold text-sky-700 dark:text-sky-400">
              {liveAnomalies.unusualIps.length}
            </span>
          </div>
          {liveAnomalies.unusualIps.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              No high-frequency IP clusters detected.
            </p>
          ) : (
            <ul className="space-y-1 text-xs font-mono text-slate-700 dark:text-slate-300">
              {liveAnomalies.unusualIps.slice(0, 4).map(([ip, cnt]) => (
                <li key={ip} className="flex justify-between">
                  <span>{ip}</span>
                  <span className="text-sky-700 dark:text-sky-400 font-medium">
                    {cnt} events
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-4 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-900 dark:text-slate-100">
              Suspicious Access / Execution
            </span>
            <span className="font-mono tabular-nums font-semibold text-red-700 dark:text-red-400">
              {liveAnomalies.suspicious.length}
            </span>
          </div>
          {liveAnomalies.suspicious.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              No suspicious command or exfiltration patterns flagged.
            </p>
          ) : (
            <ul className="space-y-1 text-xs text-slate-700 dark:text-slate-300">
              {liveAnomalies.suspicious.slice(0, 3).map((item, i) => (
                <li key={i} className="flex items-start gap-1.5">
                  <ShieldAlert className="w-3.5 h-3.5 text-red-700 dark:text-red-400 shrink-0 mt-0.5" />
                  <span className="truncate">{item}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {/* Stored Events Table */}
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Preserved Security Event Records ({filteredEvents.length})
          </h2>
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search IP, host, user, payload..."
                className="pl-8 pr-3 py-1.5 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500"
              />
            </div>
            <select
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              aria-label="Filter logs by source"
              className="px-3 py-1.5 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-800 dark:text-slate-200"
            >
              <option value="all">All Sources</option>
              <option value="Auth">Auth</option>
              <option value="Network">Network</option>
              <option value="Firewall">Firewall</option>
              <option value="Server">Server</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 text-[11px] font-medium text-slate-600 dark:text-slate-400">
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-4">Event ID</th>
                <th className="py-3 px-4">Source</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Network / Host</th>
                <th className="py-3 px-4">Summary & Raw Record</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {filteredEvents.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-slate-500 dark:text-slate-400">
                    No stored security events match your search.
                  </td>
                </tr>
              ) : (
                filteredEvents.slice(0, 100).map((ev) => (
                  <tr
                    key={ev.id}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                  >
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {new Date(ev.eventTimestamp).toISOString().replace('T', ' ').slice(0, 19)}
                    </td>
                    <td className="py-3 px-4 font-mono font-medium text-blue-700 dark:text-sky-400 whitespace-nowrap">
                      {ev.eventCode}
                    </td>
                    <td className="py-3 px-4 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {ev.source}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <SeverityIndicator severity={ev.severity} />
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {ev.srcIp || '—'} → {ev.dstIp || ev.host || '—'}
                    </td>
                    <td className="py-3 px-4 max-w-md">
                      <div className="text-slate-900 dark:text-slate-100 truncate">
                        {ev.summary}
                      </div>
                      <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                        {ev.rawLog}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
