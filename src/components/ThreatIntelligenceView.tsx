import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Globe,
  Loader2,
  Search,
} from 'lucide-react';
import { WorkspaceBootstrapResponse } from '../types/threatlens';
import { SeverityIndicator, StatusIndicator } from './StatusBadges';

interface ThreatIntelligenceViewProps {
  workspace: WorkspaceBootstrapResponse;
  onLookupIntel: (payload: {
    indicator: string;
    indicatorType?: string;
    incidentId?: number;
    sampleMode: boolean;
  }) => Promise<void>;
}

const QUICK_INDICATORS = [
  { label: '185.220.101.47 (Sample C2 IP)', value: '185.220.101.47', sample: true },
  { label: '45.155.205.91 (Sample DNS Exfil)', value: '45.155.205.91', sample: true },
  { label: 'c2-updates.cdn-edge-dns.net', value: 'c2-updates.cdn-edge-dns.net', sample: true },
  { label: 'CVE-2024-3094 (NVD Live)', value: 'CVE-2024-3094', sample: false },
  { label: '8.8.8.8 (Public DNS IP)', value: '8.8.8.8', sample: false },
];

export function ThreatIntelligenceView({
  workspace,
  onLookupIntel,
}: ThreatIntelligenceViewProps) {
  const [indicator, setIndicator] = useState('');
  const [indicatorType, setIndicatorType] = useState<string>('');
  const [incidentId, setIncidentId] = useState<string>('');
  const [useBaselineFeed, setUseBaselineFeed] = useState<boolean>(() =>
    workspace.incidents.some((i) => i.isSample)
  );
  const [searchFilter, setSearchFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedEvidence, setExpandedEvidence] = useState<Record<number, boolean>>({});

  const filteredResults = useMemo(() => {
    const q = searchFilter.toLowerCase().trim();
    if (!q) return workspace.intelResults;
    return workspace.intelResults.filter(
      (r) =>
        (r.indicatorValue || '').toLowerCase().includes(q) ||
        r.provider.toLowerCase().includes(q) ||
        r.reputationSummary.toLowerCase().includes(q) ||
        r.conclusion.toLowerCase().includes(q)
    );
  }, [workspace.intelResults, searchFilter]);

  const handleLookup = async (e?: React.FormEvent, override?: { value: string; sample: boolean }) => {
    e?.preventDefault();
    const target = (override ? override.value : indicator).trim();
    if (!target) {
      setError('Enter an IP address, domain, URL, file hash, or CVE identifier.');
      return;
    }
    setError(null);
    setLoading(true);
    try {
      await onLookupIntel({
        indicator: target,
        indicatorType: override ? undefined : indicatorType || undefined,
        incidentId: incidentId ? Number(incidentId) : undefined,
        sampleMode: override ? override.sample : useBaselineFeed,
      });
      if (!override) {
        setIndicator('');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Threat intelligence lookup failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Lookup Form */}
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
              Threat Intelligence Lookup
            </h1>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Query IP reputation, abuse confidence, ASN/country, domain & URL risk, malware associations, and NVD CVEs. Unconfigured providers are transparently reported as inconclusive.
            </p>
          </div>
          <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={useBaselineFeed}
              onChange={(e) => setUseBaselineFeed(e.target.checked)}
              className="rounded border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-blue-600 focus:ring-blue-500"
            />
            <span>Include Baseline Threat Feed</span>
          </label>
        </div>

        <form onSubmit={(e) => handleLookup(e)} className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <input
            type="text"
            value={indicator}
            onChange={(e) => setIndicator(e.target.value)}
            placeholder="IP, domain, URL, SHA256/MD5 hash, or CVE-YYYY-NNNN..."
            className="md:col-span-5 px-3.5 py-2 text-xs font-mono bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-blue-600"
          />
          <select
            value={indicatorType}
            onChange={(e) => setIndicatorType(e.target.value)}
            aria-label="Indicator type"
            className="md:col-span-2 px-3 py-2 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-800 dark:text-slate-200"
          >
            <option value="">Auto-detect Type</option>
            <option value="ip">IP Address</option>
            <option value="domain">Domain</option>
            <option value="url">URL</option>
            <option value="hash">File Hash</option>
            <option value="cve">CVE ID</option>
          </select>
          <select
            value={incidentId}
            onChange={(e) => setIncidentId(e.target.value)}
            aria-label="Attach to incident"
            className="md:col-span-3 px-3 py-2 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-800 dark:text-slate-200"
          >
            <option value="">Standalone Lookup</option>
            {workspace.incidents.map((inc) => (
              <option key={inc.id} value={inc.id}>
                {inc.incidentCode} · {inc.title.slice(0, 32)}
              </option>
            ))}
          </select>
          <button
            type="submit"
            disabled={loading}
            className="md:col-span-2 inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded-lg transition-colors"
          >
            {loading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Globe className="w-3.5 h-3.5" />}
            <span>{loading ? 'Querying...' : 'Run Lookup'}</span>
          </button>
        </form>

        <div className="flex flex-wrap items-center gap-2 pt-1">
          <span className="text-[11px] text-slate-500 dark:text-slate-400">Quick Lookups:</span>
          {QUICK_INDICATORS.map((q) => (
            <button
              key={q.value}
              type="button"
              disabled={loading}
              onClick={() => handleLookup(undefined, { value: q.value, sample: q.sample })}
              className="px-2.5 py-1 text-[11px] font-mono text-slate-700 dark:text-slate-300 bg-slate-50 dark:bg-slate-800/80 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-300 dark:border-slate-700 rounded transition-colors"
            >
              {q.label}
            </button>
          ))}
        </div>

        {error && (
          <div className="p-3 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-lg text-xs text-red-800 dark:text-red-300">
            {error}
          </div>
        )}
      </div>

      {/* Tracked Indicators Summary */}
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Tracked Threat Indicators
          </h2>
          <span className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
            {workspace.indicators.length} total
          </span>
        </div>
        {workspace.indicators.length === 0 ? (
          <p className="text-xs text-slate-500 dark:text-slate-400">
            No indicators recorded yet. Run a threat lookup above or investigate an incident.
          </p>
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {workspace.indicators.slice(0, 8).map((ind) => (
              <button
                key={ind.id}
                type="button"
                onClick={() => setSearchFilter(ind.indicatorValue)}
                className="text-left p-3 bg-slate-50 dark:bg-slate-900/70 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg space-y-1.5 transition-colors"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-mono font-semibold uppercase text-blue-700 dark:text-sky-400">
                    {ind.indicatorType}
                  </span>
                  <SeverityIndicator severity={ind.riskLevel} />
                </div>
                <div className="font-mono text-xs text-slate-900 dark:text-slate-100 truncate">
                  {ind.indicatorValue}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">
                  {ind.isSample ? 'Sample' : 'Observed'} ·{' '}
                  {new Date(ind.lastSeenAt).toISOString().slice(0, 10)}
                </div>
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Results Table */}
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Provider Intelligence Ledger
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Source-attributed VirusTotal, AbuseIPDB, URLScan.io, URLhaus, NVD, and Baseline Threat Feed findings.
            </p>
          </div>
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchFilter}
              onChange={(e) => setSearchFilter(e.target.value)}
              placeholder="Filter indicator or source..."
              className="pl-8 pr-3 py-1.5 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-blue-600"
            />
          </div>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {filteredResults.length === 0 ? (
            <div className="p-10 text-center text-xs text-slate-500 dark:text-slate-400">
              No intelligence results match your filter.
            </div>
          ) : (
            filteredResults.map((res) => {
              const isOpen = !!expandedEvidence[res.id];
              return (
                <div
                  key={res.id}
                  className="p-4 hover:bg-slate-50 dark:hover:bg-slate-800/40 space-y-2.5 transition-colors"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-2.5 text-xs">
                      <span className="font-mono font-semibold text-blue-700 dark:text-sky-400">
                        {res.indicatorValue || `#${res.indicatorId}`}
                      </span>
                      <span className="text-[11px] font-mono uppercase text-slate-500 dark:text-slate-400">
                        [{res.indicatorType || 'ioc'}]
                      </span>
                      <span aria-hidden="true" className="text-slate-400 dark:text-slate-600">
                        ·
                      </span>
                      <span className="font-medium text-slate-900 dark:text-slate-100">
                        {res.provider}
                      </span>
                      <StatusIndicator status={res.providerStatus} />
                      <SeverityIndicator severity={res.riskLevel} />
                      {res.isSample && (
                        <span className="text-[11px] text-amber-700 dark:text-amber-400 font-medium">
                          Sample
                        </span>
                      )}
                    </div>

                    <span className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {new Date(res.lookedUpAt).toISOString().replace('T', ' ').slice(0, 19)} UTC
                    </span>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-12 gap-3 text-xs">
                    <div className="md:col-span-4 space-y-1 text-slate-700 dark:text-slate-300">
                      <div>
                        <span className="text-slate-500 dark:text-slate-400">Abuse / Risk Score: </span>
                        <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                          {res.abuseScore !== null ? `${res.abuseScore}/100` : 'N/A'}
                        </span>
                      </div>
                      <div>
                        <span className="text-slate-500 dark:text-slate-400">Geo / ASN: </span>
                        <span className="font-mono text-slate-800 dark:text-slate-200">
                          {[res.country, res.asn].filter(Boolean).join(' · ') || 'Unavailable'}
                        </span>
                      </div>
                    </div>

                    <div className="md:col-span-8 space-y-1">
                      <div className="text-slate-900 dark:text-slate-100 font-medium">
                        {res.reputationSummary}
                      </div>
                      <div className="flex items-start gap-1.5 text-slate-600 dark:text-slate-400">
                        {res.providerStatus === 'unconfigured' && (
                          <AlertTriangle className="w-3.5 h-3.5 text-amber-700 dark:text-amber-400 shrink-0 mt-0.5" />
                        )}
                        <span>{res.conclusion}</span>
                      </div>
                    </div>
                  </div>

                  <div>
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedEvidence((prev) => ({ ...prev, [res.id]: !prev[res.id] }))
                      }
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100"
                    >
                      {isOpen ? (
                        <ChevronDown className="w-3.5 h-3.5" />
                      ) : (
                        <ChevronRight className="w-3.5 h-3.5" />
                      )}
                      <span>{isOpen ? 'Hide Raw Evidence' : 'Inspect Provider Evidence JSON'}</span>
                    </button>
                    {isOpen && (
                      <pre className="mt-2 p-3 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-[11px] font-mono text-slate-800 dark:text-slate-200 overflow-x-auto max-h-48">
                        {JSON.stringify(res.evidence, null, 2)}
                      </pre>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
