import { useState } from 'react';
import { CheckCircle2, Database, KeyRound, Loader2, Trash2, XCircle } from 'lucide-react';
import { WorkspaceBootstrapResponse } from '../types/threatlens';

interface SettingsViewProps {
  workspace: WorkspaceBootstrapResponse;
  onLoadDemo: () => Promise<void>;
  onClearDemo: () => Promise<void>;
}

export function SettingsView({
  workspace,
  onLoadDemo,
  onClearDemo,
}: SettingsViewProps) {
  const [busy, setBusy] = useState(false);

  const hasDemo =
    workspace.alerts.some((a) => a.isDemo) ||
    workspace.incidents.some((i) => i.isDemo);

  const providerRows = [
    {
      name: 'Gemini AI Reasoning Engine',
      envVar: 'GEMINI_API_KEY',
      configured: workspace.providers.geminiConfigured,
      purpose: 'Autonomous multi-step investigation & tool calling',
    },
    {
      name: 'VirusTotal API v3',
      envVar: 'VIRUSTOTAL_API_KEY',
      configured: workspace.providers.virusTotalConfigured,
      purpose: 'IP, domain, URL, and file hash reputation telemetry',
    },
    {
      name: 'AbuseIPDB API v2',
      envVar: 'ABUSEIPDB_API_KEY',
      configured: workspace.providers.abuseIpDbConfigured,
      purpose: 'Abuse confidence scores, ISP, and country telemetry',
    },
    {
      name: 'URLScan.io API',
      envVar: 'URLSCAN_API_KEY (Optional)',
      configured: true,
      purpose: 'Historical web sandbox scans, domain snapshots, and ASN/country telemetry',
      note: workspace.providers.urlScanConfigured
        ? 'API Key Configured (Higher Quota)'
        : 'Public Search Tier Active',
    },
    {
      name: 'National Vulnerability Database (NVD 2.0)',
      envVar: 'NVD_API_KEY (Optional)',
      configured: true,
      purpose: 'CVE CVSS scoring and vulnerability metadata lookup',
      note: workspace.providers.nvdConfigured
        ? 'API Key Configured (Higher Rate Limit)'
        : 'Public Unauthenticated Tier Active',
    },
    {
      name: 'URLhaus (abuse.ch)',
      envVar: 'URLHAUS_AUTH_KEY',
      configured: workspace.providers.urlHausPublicEnabled,
      purpose: 'Malware distribution URL and host correlation',
    },
  ];

  const handleDemoToggle = async () => {
    setBusy(true);
    try {
      if (hasDemo) await onClearDemo();
      else await onLoadDemo();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="bg-[#0D1320] border border-slate-800/90 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">
            Platform Settings & Provider Configuration
          </h1>
          <p className="text-xs text-slate-400">
            Secrets are managed exclusively on the server via AI Studio Settings &gt; Secrets. ThreatLens AI never stores or exposes API keys in browser storage.
          </p>
        </div>

        <button
          type="button"
          disabled={busy}
          onClick={handleDemoToggle}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg transition-colors"
        >
          {busy ? (
            <Loader2 className="w-3.5 h-3.5 animate-spin" />
          ) : hasDemo ? (
            <Trash2 className="w-3.5 h-3.5" />
          ) : (
            <Database className="w-3.5 h-3.5" />
          )}
          <span>{hasDemo ? 'Clear Demo Sample Data' : 'Load Demo Sample Data'}</span>
        </button>
      </div>

      {(!workspace.providers.virusTotalConfigured ||
        !workspace.providers.abuseIpDbConfigured ||
        !workspace.providers.urlHausPublicEnabled) && (
        <div className="bg-[#0D1320] border border-blue-900/50 rounded-xl p-4 text-xs text-slate-300 space-y-1.5">
          <div className="font-semibold text-cyan-400">
            How to Activate VirusTotal, AbuseIPDB, and Authenticated Feed Keys
          </div>
          <p className="text-slate-400 leading-relaxed">
            To enable live VirusTotal, AbuseIPDB, and URLhaus lookups, open the AI Studio <span className="text-slate-200 font-medium">Settings &gt; Secrets</span> panel and add <span className="font-mono text-slate-200">VIRUSTOTAL_API_KEY</span>, <span className="font-mono text-slate-200">ABUSEIPDB_API_KEY</span>, and <span className="font-mono text-slate-200">URLHAUS_AUTH_KEY</span> (plus optional <span className="font-mono text-slate-200">URLSCAN_API_KEY</span> and <span className="font-mono text-slate-200">NVD_API_KEY</span>). URLScan.io public search and NVD 2.0 are already active without extra keys.
          </p>
        </div>
      )}

      {/* Server Provider Status */}
      <div className="bg-[#0D1320] border border-slate-800/90 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-cyan-400" />
          <h2 className="text-sm font-semibold text-slate-100">
            Server-Side API Provider Status
          </h2>
        </div>

        <div className="divide-y divide-slate-800/70">
          {providerRows.map((p) => (
            <div
              key={p.name}
              className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-4 text-xs"
            >
              <div className="space-y-0.5">
                <div className="font-semibold text-slate-100">{p.name}</div>
                <div className="text-slate-400">{p.purpose}</div>
              </div>
              <div className="flex items-center gap-4">
                <span className="font-mono text-slate-400">{p.envVar}</span>
                {p.configured ? (
                  <span className="inline-flex items-center gap-1.5 text-emerald-400 font-medium">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>{p.note || 'Configured'}</span>
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 text-amber-400 font-medium">
                    <XCircle className="w-3.5 h-3.5" />
                    <span>Not Configured</span>
                  </span>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Recent Audit Logs */}
      <div className="bg-[#0D1320] border border-slate-800/90 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800">
          <h2 className="text-sm font-semibold text-slate-100">
            Security & Analyst Audit Trail ({workspace.auditLogs.length})
          </h2>
        </div>
        <div className="overflow-x-auto max-h-96 overflow-y-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 bg-[#060911] text-[11px] font-medium text-slate-400">
                <th className="py-2.5 px-4">Timestamp</th>
                <th className="py-2.5 px-4">Actor</th>
                <th className="py-2.5 px-4">Action</th>
                <th className="py-2.5 px-4">Resource</th>
                <th className="py-2.5 px-4">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-xs">
              {workspace.auditLogs.map((log) => (
                <tr key={log.id} className="hover:bg-[#11192B]">
                  <td className="py-2.5 px-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                    {new Date(log.createdAt).toISOString().replace('T', ' ').slice(0, 19)}
                  </td>
                  <td className="py-2.5 px-4 text-slate-200 whitespace-nowrap">
                    {log.actorEmail} ({log.actorRole})
                  </td>
                  <td className="py-2.5 px-4 font-mono text-cyan-400 whitespace-nowrap">
                    {log.action}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-300 whitespace-nowrap">
                    {log.resourceType}:{log.resourceId}
                  </td>
                  <td className="py-2.5 px-4 text-slate-300 max-w-md truncate">
                    {log.details}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
