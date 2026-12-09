import { FormEvent, useState } from 'react';
import { CheckCircle2, Database, KeyRound, Loader2, ShieldCheck, Trash2, XCircle } from 'lucide-react';
import { WorkspaceBootstrapResponse } from '../types/threatlens';

interface SettingsViewProps {
  workspace: WorkspaceBootstrapResponse;
  onLoadSample: () => Promise<void>;
  onClearSample: () => Promise<void>;
  onUpdateReviewerConfig?: (payload: {
    email?: string;
    password?: string;
    enabled?: boolean;
  }) => Promise<void>;
}

export function SettingsView({
  workspace,
  onLoadSample,
  onClearSample,
  onUpdateReviewerConfig,
}: SettingsViewProps) {
  const [busy, setBusy] = useState(false);
  const [reviewerEmail, setReviewerEmail] = useState(
    workspace.reviewerAccess?.email || 'reviewer@threatlens.ai'
  );
  const [reviewerPassword, setReviewerPassword] = useState('');
  const [reviewerEnabled, setReviewerEnabled] = useState(
    workspace.reviewerAccess?.enabled ?? true
  );
  const [savingReviewer, setSavingReviewer] = useState(false);
  const [reviewerMsg, setReviewerMsg] = useState<string | null>(null);
  const [reviewerErr, setReviewerErr] = useState<string | null>(null);

  const isAdmin = workspace.user.role === 'Admin';
  const reviewerInfo = workspace.reviewerAccess;

  const hasSample =
    workspace.alerts.some((a) => a.isSample) ||
    workspace.incidents.some((i) => i.isSample);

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

  const handleSampleToggle = async () => {
    setBusy(true);
    try {
      if (hasSample) await onClearSample();
      else await onLoadSample();
    } finally {
      setBusy(false);
    }
  };

  const handleSaveReviewer = async (e: FormEvent) => {
    e.preventDefault();
    if (!onUpdateReviewerConfig) return;
    setReviewerMsg(null);
    setReviewerErr(null);

    if (!reviewerInfo?.configured && reviewerPassword.length < 8) {
      setReviewerErr('Enter a password of at least 8 characters to enable reviewer access.');
      return;
    }
    if (reviewerPassword && reviewerPassword.length < 8) {
      setReviewerErr('New reviewer password must be at least 8 characters.');
      return;
    }

    setSavingReviewer(true);
    try {
      await onUpdateReviewerConfig({
        email: reviewerEmail.trim(),
        ...(reviewerPassword ? { password: reviewerPassword } : {}),
        enabled: reviewerEnabled,
      });
      setReviewerPassword('');
      setReviewerMsg('Reviewer access credentials updated.');
    } catch (err) {
      setReviewerErr(
        err instanceof Error ? err.message : 'Failed to update reviewer credentials.'
      );
    } finally {
      setSavingReviewer(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            Platform Settings & Provider Configuration
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Secrets are read exclusively on the server from environment variables (AI Studio Settings &gt; Secrets or Render Environment Variables). ThreatLens AI never stores or exposes API keys in browser storage or source control.
          </p>
        </div>

        <button
          type="button"
          disabled={busy}
          onClick={handleSampleToggle}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded-lg transition-colors"
        >
          {busy ? (
            <Loader2 className="w-3.5 h-3.5 animate-spin" />
          ) : hasSample ? (
            <Trash2 className="w-3.5 h-3.5" />
          ) : (
            <Database className="w-3.5 h-3.5" />
          )}
          <span>{hasSample ? 'Clear Sample Data' : 'Load Sample Data'}</span>
        </button>
      </div>

      {(!workspace.providers.virusTotalConfigured ||
        !workspace.providers.abuseIpDbConfigured ||
        !workspace.providers.urlHausPublicEnabled) && (
        <div className="bg-blue-50/70 dark:bg-sky-950/30 border border-blue-200 dark:border-sky-900 rounded-xl p-4 text-xs text-slate-700 dark:text-slate-300 space-y-1.5">
          <div className="font-semibold text-blue-800 dark:text-sky-300">
            How to Activate VirusTotal, AbuseIPDB, and Authenticated Feed Keys
          </div>
          <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
            To enable live VirusTotal, AbuseIPDB, and URLhaus lookups permanently, add{' '}
            <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
              VIRUSTOTAL_API_KEY
            </span>
            ,{' '}
            <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
              ABUSEIPDB_API_KEY
            </span>
            , and{' '}
            <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
              URLHAUS_AUTH_KEY
            </span>{' '}
            (plus optional{' '}
            <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
              URLSCAN_API_KEY
            </span>{' '}
            and{' '}
            <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
              NVD_API_KEY
            </span>
            ) in{' '}
            <span className="text-slate-900 dark:text-slate-100 font-medium">
              AI Studio Settings &gt; Secrets
            </span>{' '}
            or your{' '}
            <span className="text-slate-900 dark:text-slate-100 font-medium">
              Render Environment Variables
            </span>
            . URLScan.io public search and NVD 2.0 are already active without extra keys.
          </p>
        </div>
      )}

      {/* Admin Reviewer Credentials Management */}
      {isAdmin && onUpdateReviewerConfig && (
        <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-blue-600 dark:text-sky-400" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Reviewer Access Credentials
              </h2>
            </div>
            <span className="text-xs text-slate-600 dark:text-slate-400">
              {reviewerInfo?.source === 'env'
                ? 'Active via REVIEWER_PASSWORD environment variable'
                : reviewerInfo?.configured
                ? reviewerInfo.enabled
                  ? 'Active (Analyst Role)'
                  : 'Disabled'
                : 'Not configured yet'}
            </span>
          </div>

          <div className="p-5 space-y-4">
            {reviewerInfo?.source === 'env' ? (
              <div className="text-xs text-slate-700 dark:text-slate-300 space-y-1">
                <p>
                  Reviewer login is active for{' '}
                  <span className="font-mono font-medium text-blue-700 dark:text-sky-400">
                    {reviewerInfo.email}
                  </span>{' '}
                  using the server{' '}
                  <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
                    REVIEWER_PASSWORD
                  </span>{' '}
                  environment variable.
                </p>
                <p className="text-slate-600 dark:text-slate-400">
                  Environment variables override database credentials. Update or remove{' '}
                  <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
                    REVIEWER_PASSWORD
                  </span>{' '}
                  in your hosting settings to rotate it.
                </p>
              </div>
            ) : (
              <form onSubmit={handleSaveReviewer} className="space-y-4">
                <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  Share these Analyst credentials with external software reviewers so they can sign in without Google OAuth. Passwords are stored salted and hashed on the server.
                </p>

                {reviewerErr && (
                  <div className="p-3 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-lg text-xs text-red-800 dark:text-red-300">
                    {reviewerErr}
                  </div>
                )}
                {reviewerMsg && (
                  <div className="p-3 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800 rounded-lg text-xs text-emerald-900 dark:text-emerald-300">
                    {reviewerMsg}
                  </div>
                )}

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="space-y-1.5">
                    <label
                      htmlFor="admin-reviewer-email"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                    >
                      Reviewer Email
                    </label>
                    <input
                      id="admin-reviewer-email"
                      type="email"
                      required
                      value={reviewerEmail}
                      onChange={(e) => setReviewerEmail(e.target.value)}
                      className="w-full px-3 py-2 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 focus:border-blue-600 focus:outline-none rounded-lg text-slate-900 dark:text-slate-100"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <label
                      htmlFor="admin-reviewer-password"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                    >
                      {reviewerInfo?.configured
                        ? 'New Reviewer Password (leave blank to keep current)'
                        : 'Set Reviewer Password (min 8 chars)'}
                    </label>
                    <input
                      id="admin-reviewer-password"
                      type="password"
                      autoComplete="new-password"
                      value={reviewerPassword}
                      onChange={(e) => setReviewerPassword(e.target.value)}
                      placeholder={
                        reviewerInfo?.configured
                          ? 'Enter new password to rotate'
                          : 'Minimum 8 characters'
                      }
                      className="w-full px-3 py-2 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 focus:border-blue-600 focus:outline-none rounded-lg text-slate-900 dark:text-slate-100 placeholder-slate-400 dark:placeholder-slate-500"
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
                  <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={reviewerEnabled}
                      onChange={(e) => setReviewerEnabled(e.target.checked)}
                      className="rounded border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-blue-600 focus:ring-blue-500"
                    />
                    <span>Enable reviewer credential sign-in</span>
                  </label>

                  <button
                    type="submit"
                    disabled={savingReviewer}
                    className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded-lg transition-colors"
                  >
                    {savingReviewer && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                    <span>Save Reviewer Credentials</span>
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {/* Server Provider Status */}
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-blue-600 dark:text-sky-400" />
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Server-Side API Provider Status
          </h2>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {providerRows.map((p) => (
            <div
              key={p.name}
              className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-4 text-xs"
            >
              <div className="space-y-0.5">
                <div className="font-semibold text-slate-900 dark:text-slate-100">{p.name}</div>
                <div className="text-slate-600 dark:text-slate-400">{p.purpose}</div>
              </div>
              <div className="flex items-center gap-4">
                <span className="font-mono text-slate-600 dark:text-slate-400">{p.envVar}</span>
                {p.configured ? (
                  <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400 font-medium">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>{p.note || 'Configured'}</span>
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 text-amber-700 dark:text-amber-400 font-medium">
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
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Security & Analyst Audit Trail ({workspace.auditLogs.length})
          </h2>
        </div>
        <div className="overflow-x-auto max-h-96 overflow-y-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 text-[11px] font-medium text-slate-600 dark:text-slate-400">
                <th className="py-2.5 px-4">Timestamp</th>
                <th className="py-2.5 px-4">Actor</th>
                <th className="py-2.5 px-4">Action</th>
                <th className="py-2.5 px-4">Resource</th>
                <th className="py-2.5 px-4">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {workspace.auditLogs.map((log) => (
                <tr
                  key={log.id}
                  className="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                >
                  <td className="py-2.5 px-4 font-mono tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                    {new Date(log.createdAt).toISOString().replace('T', ' ').slice(0, 19)}
                  </td>
                  <td className="py-2.5 px-4 text-slate-800 dark:text-slate-200 whitespace-nowrap">
                    {log.actorEmail} ({log.actorRole})
                  </td>
                  <td className="py-2.5 px-4 font-mono font-medium text-blue-700 dark:text-sky-400 whitespace-nowrap">
                    {log.action}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    {log.resourceType}:{log.resourceId}
                  </td>
                  <td className="py-2.5 px-4 text-slate-700 dark:text-slate-300 max-w-md truncate">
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
