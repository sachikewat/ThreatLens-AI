import { useMemo, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  ArrowRight,
  CheckCircle2,
  Clock,
  Database,
  Loader2,
  RefreshCw,
  Shield,
  Trash2,
} from 'lucide-react';
import { WorkspaceBootstrapResponse } from '../types/threatlens';
import { SeverityIndicator, StatusIndicator } from './StatusBadges';

interface DashboardViewProps {
  workspace: WorkspaceBootstrapResponse;
  isDark: boolean;
  onRefresh: () => Promise<void>;
  onLoadSample: () => Promise<void>;
  onClearSample: () => Promise<void>;
  onNavigateIncident: (incidentId: number) => void;
  onInvestigateIncident: (incidentId: number) => void;
  onNavigatePage: (page: string) => void;
}

const SOURCE_DOT_COLORS = [
  '#2563eb',
  '#0284c7',
  '#4f46e5',
  '#0d9488',
  '#d97706',
  '#64748b',
];

export function DashboardView({
  workspace,
  isDark,
  onRefresh,
  onLoadSample,
  onClearSample,
  onNavigateIncident,
  onInvestigateIncident,
  onNavigatePage,
}: DashboardViewProps) {
  const [dateFilter, setDateFilter] = useState<'all' | '24h' | '7d'>('all');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [sourceFilter, setSourceFilter] = useState<string>('all');
  const [streamSeverity, setStreamSeverity] = useState<
    'all' | 'Critical' | 'High' | 'Medium' | 'Low'
  >('all');
  const [hoveredFlow, setHoveredFlow] = useState<string | null>(null);
  const [sampleBusy, setSampleBusy] = useState(false);
  const [refreshBusy, setRefreshBusy] = useState(false);

  const hasSampleData = useMemo(
    () =>
      workspace.alerts.some((a) => a.isSample) ||
      workspace.incidents.some((i) => i.isSample),
    [workspace.alerts, workspace.incidents]
  );

  const allSources = useMemo(() => {
    const set = new Set<string>();
    workspace.incidents.forEach((i) => set.add(i.source));
    workspace.alerts.forEach((a) => set.add(a.source));
    return Array.from(set);
  }, [workspace.incidents, workspace.alerts]);

  const withinDate = (iso: string) => {
    if (dateFilter === 'all') return true;
    const ms = Date.now() - new Date(iso).getTime();
    if (dateFilter === '24h') return ms <= 1000 * 60 * 60 * 24;
    return ms <= 1000 * 60 * 60 * 24 * 7;
  };

  const filteredAlerts = useMemo(
    () =>
      workspace.alerts.filter((a) => {
        if (!withinDate(a.detectedAt)) return false;
        if (severityFilter !== 'all' && a.severity !== severityFilter) return false;
        if (statusFilter !== 'all' && a.status !== statusFilter) return false;
        if (sourceFilter !== 'all' && a.source !== sourceFilter) return false;
        return true;
      }),
    [workspace.alerts, dateFilter, severityFilter, statusFilter, sourceFilter]
  );

  const filteredIncidents = useMemo(
    () =>
      workspace.incidents.filter((i) => {
        if (!withinDate(i.createdAt)) return false;
        if (severityFilter !== 'all' && i.severity !== severityFilter) return false;
        if (statusFilter !== 'all' && i.status !== statusFilter) return false;
        if (sourceFilter !== 'all' && i.source !== sourceFilter) return false;
        return true;
      }),
    [workspace.incidents, dateFilter, severityFilter, statusFilter, sourceFilter]
  );

  const filteredEvents = useMemo(
    () =>
      workspace.events.filter((e) => {
        if (!withinDate(e.eventTimestamp)) return false;
        if (severityFilter !== 'all' && e.severity !== severityFilter) return false;
        return true;
      }),
    [workspace.events, dateFilter, severityFilter]
  );

  // Flow diagram left nodes: top telemetry & alert sources from PostgreSQL
  const flowSources = useMemo(() => {
    const counts = new Map<string, number>();
    filteredAlerts.forEach((a) => {
      counts.set(a.source, (counts.get(a.source) || 0) + 1);
    });
    filteredEvents.forEach((e) => {
      counts.set(e.source, (counts.get(e.source) || 0) + 1);
    });
    const sorted = Array.from(counts.entries())
      .map(([name, count], idx) => ({
        id: `src-${name}`,
        name,
        count,
        color: SOURCE_DOT_COLORS[idx % SOURCE_DOT_COLORS.length],
      }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 6);

    if (sorted.length === 0) {
      return [
        { id: 'src-none', name: 'No telemetry ingested', count: 0, color: '#94a3b8' },
      ];
    }
    return sorted;
  }, [filteredAlerts, filteredEvents]);

  // Flow diagram right nodes: real incident & approval outcomes
  const flowOutcomes = useMemo(() => {
    const resolved = filteredIncidents.filter(
      (i) => i.status === 'Resolved' || i.status === 'Contained'
    ).length;
    const investigating = filteredIncidents.filter(
      (i) => i.status === 'Investigating'
    ).length;
    const needsYou = filteredIncidents.filter(
      (i) => i.status === 'Pending Approval'
    ).length;
    const queued = filteredIncidents.filter((i) => i.status === 'New').length;
    const falsePositive = filteredIncidents.filter(
      (i) => i.status === 'False Positive'
    ).length;
    const correlatedEvents = filteredEvents.length;

    return [
      {
        id: 'out-resolved',
        label: 'Contained & resolved',
        sub: 'Verified containment or closure',
        count: resolved,
        color: '#16a34a',
        targetPage: 'incidents',
      },
      {
        id: 'out-investigating',
        label: 'Active AI triage',
        sub: 'Autonomous evidence gathering',
        count: investigating,
        color: '#2563eb',
        targetPage: 'investigation',
      },
      {
        id: 'out-needs-you',
        label: 'Needs approval',
        sub: 'Human-gated action waiting',
        count: needsYou,
        color: '#dc2626',
        targetPage: 'approvals',
      },
      {
        id: 'out-queued',
        label: 'Waiting for triage',
        sub: 'New alert or incident queued',
        count: queued,
        color: '#d97706',
        targetPage: 'alerts',
      },
      {
        id: 'out-events',
        label: 'Correlated log events',
        sub: 'Preserved telemetry records',
        count: correlatedEvents,
        color: '#64748b',
        targetPage: 'logs',
      },
      {
        id: 'out-fp',
        label: 'Dismissed as benign',
        sub: 'Marked false positive',
        count: falsePositive,
        color: '#94a3b8',
        targetPage: 'incidents',
      },
    ];
  }, [filteredIncidents, filteredEvents]);

  const totalFlowInput = useMemo(
    () => filteredAlerts.length + filteredEvents.length,
    [filteredAlerts.length, filteredEvents.length]
  );

  // Incoming alert stream (right rail)
  const streamAlerts = useMemo(() => {
    return workspace.alerts.filter((a) => {
      if (streamSeverity !== 'all' && a.severity !== streamSeverity) return false;
      return true;
    });
  }, [workspace.alerts, streamSeverity]);

  const incidentByAlertId = useMemo(
    () => new Map(workspace.incidents.map((i) => [i.alertId, i])),
    [workspace.incidents]
  );

  // Real DB-derived KPIs
  const totalAlerts = filteredAlerts.length;
  const criticalIncidents = filteredIncidents.filter((i) => i.severity === 'Critical').length;
  const highRiskIncidents = filteredIncidents.filter((i) => i.severity === 'High').length;
  const suspiciousIps = workspace.indicators.filter(
    (ind) =>
      ind.indicatorType === 'ip' &&
      (ind.riskLevel === 'Critical' || riskIsElevated(ind.riskLevel))
  ).length;
  const activeInvestigations = filteredIncidents.filter(
    (i) => i.status === 'Investigating' || i.status === 'Pending Approval'
  ).length;
  const resolvedIncidents = filteredIncidents.filter(
    (i) => i.status === 'Resolved' || i.status === 'Contained'
  ).length;

  // Severity distribution chart data
  const severityChartData = useMemo(
    () => [
      {
        name: 'Critical',
        count: filteredIncidents.filter((i) => i.severity === 'Critical').length,
      },
      {
        name: 'High',
        count: filteredIncidents.filter((i) => i.severity === 'High').length,
      },
      {
        name: 'Medium',
        count: filteredIncidents.filter((i) => i.severity === 'Medium').length,
      },
      {
        name: 'Low',
        count: filteredIncidents.filter((i) => i.severity === 'Low').length,
      },
    ],
    [filteredIncidents]
  );

  // Threat detection trends grouped by hour bucket
  const trendChartData = useMemo(() => {
    const buckets = new Map<string, { bucket: string; alerts: number; events: number }>();
    const addPoint = (iso: string, key: 'alerts' | 'events') => {
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return;
      const label = `${d.toISOString().slice(5, 10)} ${d.toISOString().slice(11, 13)}:00`;
      const existing = buckets.get(label) || { bucket: label, alerts: 0, events: 0 };
      existing[key] += 1;
      buckets.set(label, existing);
    };
    filteredAlerts.forEach((a) => addPoint(a.detectedAt, 'alerts'));
    filteredEvents.forEach((e) => addPoint(e.eventTimestamp, 'events'));
    const sorted = Array.from(buckets.values()).sort((a, b) =>
      a.bucket.localeCompare(b.bucket)
    );
    return sorted.length > 0
      ? sorted
      : [{ bucket: 'No Data', alerts: 0, events: 0 }];
  }, [filteredAlerts, filteredEvents]);

  // Capabilities / Agents summary strip
  const pipelineCards = useMemo(() => {
    const enabledMcp = workspace.mcpIntegrations.filter((m) => m.enabled).length;
    const pendingGate = workspace.approvals.filter((a) => a.status === 'Pending').length;
    return [
      {
        title: 'AI Triage Engine',
        metric: `${workspace.sessions.length} runs`,
        status: workspace.providers.geminiConfigured ? 'Ready' : 'Key needed',
        ok: workspace.providers.geminiConfigured,
        page: 'investigation',
      },
      {
        title: 'Threat Intelligence',
        metric: `${workspace.indicators.length} IOCs`,
        status: 'Active',
        ok: true,
        page: 'intel',
      },
      {
        title: 'Log & SIEM Parser',
        metric: `${workspace.events.length} events`,
        status: 'Active',
        ok: true,
        page: 'logs',
      },
      {
        title: 'MITRE ATT&CK',
        metric: `${workspace.mitreTechniques.filter((m) => m.incidentId !== null).length} mapped`,
        status: 'Active',
        ok: true,
        page: 'mitre',
      },
      {
        title: 'Approval Gate',
        metric: `${pendingGate} pending`,
        status: pendingGate > 0 ? 'Attention' : 'Clear',
        ok: pendingGate === 0,
        page: 'approvals',
      },
      {
        title: 'MCP Tool Registry',
        metric: `${enabledMcp}/${workspace.mcpIntegrations.length} servers`,
        status: enabledMcp > 0 ? 'Connected' : 'Paused',
        ok: enabledMcp > 0,
        page: 'mcp',
      },
    ];
  }, [workspace]);

  const handleToggleSample = async () => {
    setSampleBusy(true);
    try {
      if (hasSampleData) {
        await onClearSample();
      } else {
        await onLoadSample();
      }
    } finally {
      setSampleBusy(false);
    }
  };

  const handleRefresh = async () => {
    setRefreshBusy(true);
    try {
      await onRefresh();
    } finally {
      setRefreshBusy(false);
    }
  };

  const chartGridStroke = isDark ? '#1e293b' : '#e2e8f0';
  const chartAxisStroke = isDark ? '#94a3b8' : '#64748b';
  const chartTooltipStyle = {
    backgroundColor: isDark ? '#0f172a' : '#ffffff',
    borderColor: isDark ? '#334155' : '#cbd5e1',
    fontSize: '12px',
    color: isDark ? '#f1f5f9' : '#0f172a',
    borderRadius: '8px',
  };

  const maxSourceCount = Math.max(1, ...flowSources.map((s) => s.count));
  const maxOutcomeCount = Math.max(1, ...flowOutcomes.map((o) => o.count));

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
      {/* Main Operational Stage */}
      <div className="xl:col-span-9 space-y-5 min-w-0">
        {/* Overview Header */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="min-w-0">
            <h1 className="text-xl font-display font-bold tracking-tight text-slate-900 dark:text-slate-100">
              Overview
            </h1>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
              Where your security telemetry comes from, what ThreatLens AI investigates, and incident outcomes.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleToggleSample}
              disabled={sampleBusy}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border transition-colors whitespace-nowrap ${
                hasSampleData
                  ? 'bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 border-slate-200 dark:border-slate-700'
                  : 'bg-blue-600 hover:bg-blue-700 text-white border-transparent'
              }`}
            >
              {sampleBusy ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : hasSampleData ? (
                <Trash2 className="w-3.5 h-3.5 text-slate-500 dark:text-slate-400" />
              ) : (
                <Database className="w-3.5 h-3.5" />
              )}
              <span>{hasSampleData ? 'Clear Sample Data' : 'Load Sample Data'}</span>
            </button>

            <button
              type="button"
              onClick={handleRefresh}
              disabled={refreshBusy}
              aria-label="Refresh workspace telemetry"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-white dark:bg-[#0f172a] hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors whitespace-nowrap"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${refreshBusy ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        {/* Hero Flow Diagram Card (Vigil-inspired telemetry pipeline) */}
        <section className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                How alerts flow through ThreatLens AI
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Thicker paths carry higher alert and event volume. Select any source or outcome to inspect.
              </p>
            </div>

            <div
              role="group"
              aria-label="Flow timeframe"
              className="inline-flex items-center p-0.5 bg-slate-100 dark:bg-slate-800/90 border border-slate-200 dark:border-slate-700 rounded-lg shrink-0"
            >
              {(
                [
                  { id: '24h', label: 'Today' },
                  { id: '7d', label: '7 Days' },
                  { id: 'all', label: 'All' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setDateFilter(tab.id)}
                  className={`px-2.5 py-1 text-[11.5px] font-medium rounded-md transition-colors whitespace-nowrap ${
                    dateFilter === tab.id
                      ? 'bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          {/* 3-Column Interactive SVG Flow Graph */}
          <div className="relative hidden md:grid grid-cols-[190px_1fr_220px] items-center h-[300px] gap-0">
            {/* Left Column: Telemetry Sources */}
            <div
              className="h-full grid relative z-10"
              style={{
                gridTemplateRows: `repeat(${flowSources.length}, minmax(0, 1fr))`,
              }}
            >
              {flowSources.map((src) => {
                const active = hoveredFlow === src.id || sourceFilter === src.name;
                return (
                  <button
                    key={src.id}
                    type="button"
                    onMouseEnter={() => setHoveredFlow(src.id)}
                    onMouseLeave={() => setHoveredFlow(null)}
                    onClick={() =>
                      setSourceFilter((prev) => (prev === src.name ? 'all' : src.name))
                    }
                    className={`flex items-center gap-2.5 px-2.5 rounded-lg text-left transition-colors ${
                      active
                        ? 'bg-slate-100/90 dark:bg-slate-800/80'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <span
                      className="w-7 h-7 rounded-lg flex items-center justify-center text-[11px] font-bold text-white shrink-0"
                      style={{ backgroundColor: src.color }}
                    >
                      {src.name.slice(0, 2).toUpperCase()}
                    </span>
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {src.name}
                      </div>
                      <div className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                        {src.count} {src.count === 1 ? 'record' : 'records'}
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Center SVG Bezier Streams + Orbital Engine Hub */}
            <div className="relative h-full w-full">
              <svg
                viewBox="0 0 400 300"
                preserveAspectRatio="none"
                className="w-full h-full overflow-visible"
                aria-hidden="true"
              >
                {/* Left Source -> Center Engine Curves */}
                {flowSources.map((src, idx) => {
                  const y1 = ((idx + 0.5) / flowSources.length) * 300;
                  const y2 = 150;
                  const strokeW = 1.5 + (src.count / maxSourceCount) * 5;
                  const isHighlighted =
                    hoveredFlow === src.id || sourceFilter === src.name;
                  return (
                    <g key={src.id}>
                      <path
                        d={`M 0 ${y1} C 95 ${y1}, 115 ${y2}, 200 ${y2}`}
                        fill="none"
                        stroke={
                          isHighlighted
                            ? src.color
                            : isDark
                            ? '#334155'
                            : '#cbd5e1'
                        }
                        strokeOpacity={isHighlighted ? 0.9 : 0.7}
                        strokeWidth={strokeW}
                        className="transition-all duration-200"
                      />
                      <circle
                        cx="90"
                        cy={(y1 + y2) / 2}
                        r={isHighlighted ? 3.5 : 2.5}
                        fill={src.color}
                      />
                    </g>
                  );
                })}

                {/* Center Engine -> Right Outcome Curves */}
                {flowOutcomes.map((out, idx) => {
                  const y1 = 150;
                  const y2 = ((idx + 0.5) / flowOutcomes.length) * 300;
                  const strokeW = 1.5 + (out.count / maxOutcomeCount) * 6;
                  const isHighlighted = hoveredFlow === out.id;
                  return (
                    <g key={out.id}>
                      <path
                        d={`M 200 ${y1} C 285 ${y1}, 305 ${y2}, 400 ${y2}`}
                        fill="none"
                        stroke={out.color}
                        strokeOpacity={
                          isHighlighted ? 0.95 : out.count > 0 ? 0.45 : 0.18
                        }
                        strokeWidth={strokeW}
                        className="transition-all duration-200"
                      />
                      {out.count > 0 && (
                        <circle
                          cx="312"
                          cy={(y1 + y2) / 2}
                          r={isHighlighted ? 3.5 : 2.5}
                          fill={out.color}
                        />
                      )}
                    </g>
                  );
                })}
              </svg>

              {/* Center Engine Hub Overlay */}
              <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
                <div className="mb-1.5 text-center">
                  <div className="text-xl font-display font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100 leading-none">
                    {totalFlowInput}
                  </div>
                  <div className="text-[10.5px] text-slate-500 dark:text-slate-400 mt-0.5">
                    signals in
                  </div>
                </div>

                <div className="relative w-24 h-24 rounded-full border border-dashed border-slate-300 dark:border-slate-700 bg-white/95 dark:bg-[#0f172a]/95 flex items-center justify-center shadow-xs">
                  <div className="w-16 h-16 rounded-full border border-blue-200 dark:border-sky-500/30 bg-blue-50/70 dark:bg-sky-500/10 flex items-center justify-center">
                    <Shield className="w-7 h-7 text-blue-600 dark:text-sky-400" />
                  </div>
                </div>

                <div className="mt-1.5 text-[11px] font-medium text-slate-600 dark:text-slate-400">
                  ThreatLens engine
                </div>
              </div>
            </div>

            {/* Right Column: Incident & Approval Outcomes */}
            <div
              className="h-full grid relative z-10"
              style={{
                gridTemplateRows: `repeat(${flowOutcomes.length}, minmax(0, 1fr))`,
              }}
            >
              {flowOutcomes.map((out) => {
                const active = hoveredFlow === out.id;
                return (
                  <button
                    key={out.id}
                    type="button"
                    onMouseEnter={() => setHoveredFlow(out.id)}
                    onMouseLeave={() => setHoveredFlow(null)}
                    onClick={() => onNavigatePage(out.targetPage)}
                    className={`flex items-center justify-between gap-2 px-3 rounded-lg text-left transition-colors ${
                      active
                        ? 'bg-slate-100/90 dark:bg-slate-800/80'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span
                          className="font-mono tabular-nums text-xs font-bold"
                          style={{ color: out.color }}
                        >
                          {out.count}
                        </span>
                        <span className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {out.label}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                        {out.sub}
                      </div>
                    </div>
                    <ArrowRight className="w-3 h-3 text-slate-400 shrink-0 opacity-60" />
                  </button>
                );
              })}
            </div>
          </div>

          {/* Mobile Compact Flow Summary */}
          <div className="md:hidden grid grid-cols-2 gap-3 text-xs">
            <div className="p-3 bg-slate-50 dark:bg-slate-800/60 rounded-lg border border-slate-200 dark:border-slate-700">
              <div className="text-slate-500 dark:text-slate-400">Signals In</div>
              <div className="font-mono tabular-nums text-lg font-bold text-slate-900 dark:text-slate-100">
                {totalFlowInput}
              </div>
            </div>
            <div className="p-3 bg-slate-50 dark:bg-slate-800/60 rounded-lg border border-slate-200 dark:border-slate-700">
              <div className="text-slate-500 dark:text-slate-400">Active Incidents</div>
              <div className="font-mono tabular-nums text-lg font-bold text-blue-700 dark:text-sky-400">
                {filteredIncidents.length}
              </div>
            </div>
          </div>

          {/* Quiet Telemetry Summary Footer */}
          <div className="pt-3 border-t border-slate-100 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-slate-500 dark:text-slate-400">
            <span className="font-mono tabular-nums">
              Active scope: {workspace.sessions.length} AI investigations ·{' '}
              {workspace.indicators.length} tracked IOCs · {workspace.reports.length} reports
            </span>
            {sourceFilter !== 'all' && (
              <button
                type="button"
                onClick={() => setSourceFilter('all')}
                className="text-blue-700 dark:text-sky-400 font-medium hover:underline"
              >
                Clear source filter ({sourceFilter})
              </button>
            )}
          </div>
        </section>

        {/* Agents & Pipeline Capability Cards (Vigil bottom row) */}
        <section className="space-y-2.5">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Platform agents & active pipelines
              </h2>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Real-time operational status across ThreatLens AI modules
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigatePage('mcp')}
              className="text-xs font-medium text-blue-700 dark:text-sky-400 hover:underline whitespace-nowrap"
            >
              MCP Integrations →
            </button>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
            {pipelineCards.map((card) => (
              <button
                key={card.title}
                type="button"
                onClick={() => onNavigatePage(card.page)}
                className="text-left bg-white dark:bg-[#0f172a] hover:bg-slate-50 dark:hover:bg-slate-800/80 border border-slate-200/90 dark:border-slate-800 rounded-xl p-3.5 space-y-2 transition-colors"
              >
                <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                  {card.title}
                </div>
                <div className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 truncate">
                  {card.metric}
                </div>
                <div className="flex items-center gap-1.5 text-[11px] font-medium">
                  {card.ok ? (
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                  ) : (
                    <Clock className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
                  )}
                  <span
                    className={
                      card.ok
                        ? 'text-emerald-700 dark:text-emerald-400'
                        : 'text-amber-700 dark:text-amber-400'
                    }
                  >
                    {card.status}
                  </span>
                </div>
              </button>
            ))}
          </div>
        </section>

        {/* Filters & KPI Summary */}
        <section className="space-y-4">
          <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-3.5 flex flex-wrap items-center gap-3">
            <div className="text-xs font-medium text-slate-600 dark:text-slate-400">
              Telemetry filters:
            </div>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              aria-label="Filter by severity"
              className="px-3 py-1.5 text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-800 dark:text-slate-200 focus:outline-none focus:border-blue-600"
            >
              <option value="all">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>

            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              aria-label="Filter by status"
              className="px-3 py-1.5 text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-800 dark:text-slate-200 focus:outline-none focus:border-blue-600"
            >
              <option value="all">All Statuses</option>
              <option value="New">New</option>
              <option value="Investigating">Investigating</option>
              <option value="Pending Approval">Pending Approval</option>
              <option value="Contained">Contained</option>
              <option value="Resolved">Resolved</option>
              <option value="False Positive">False Positive</option>
            </select>

            <select
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              aria-label="Filter by source"
              className="px-3 py-1.5 text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-800 dark:text-slate-200 focus:outline-none focus:border-blue-600 max-w-[220px]"
            >
              <option value="all">All Sources</option>
              {allSources.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3.5">
            {[
              {
                label: 'Security Alerts',
                value: totalAlerts,
                tone: 'text-slate-900 dark:text-slate-100',
              },
              {
                label: 'Critical Incidents',
                value: criticalIncidents,
                tone: 'text-red-700 dark:text-red-400',
              },
              {
                label: 'High-Risk Incidents',
                value: highRiskIncidents,
                tone: 'text-amber-700 dark:text-amber-400',
              },
              {
                label: 'Suspicious IPs',
                value: suspiciousIps,
                tone: 'text-sky-700 dark:text-sky-400',
              },
              {
                label: 'Active Triage',
                value: activeInvestigations,
                tone: 'text-blue-700 dark:text-blue-400',
              },
              {
                label: 'Contained / Resolved',
                value: resolvedIncidents,
                tone: 'text-emerald-700 dark:text-emerald-400',
              },
            ].map((kpi) => (
              <div
                key={kpi.label}
                className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-4 space-y-1"
              >
                <div className="text-xs text-slate-500 dark:text-slate-400 truncate">
                  {kpi.label}
                </div>
                <div
                  className={`text-2xl font-display font-bold font-mono tabular-nums ${kpi.tone}`}
                >
                  {kpi.value}
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Charts Row */}
        <section className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-8 bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Threat Detection Trends
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Alerts and ingested security events over time
              </p>
            </div>
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trendChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke={chartGridStroke} />
                  <XAxis dataKey="bucket" stroke={chartAxisStroke} fontSize={11} />
                  <YAxis stroke={chartAxisStroke} fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={chartTooltipStyle} />
                  <Area
                    type="monotone"
                    dataKey="events"
                    name="Security Events"
                    stroke="#0284c7"
                    fill="#0284c7"
                    fillOpacity={isDark ? 0.22 : 0.14}
                  />
                  <Area
                    type="monotone"
                    dataKey="alerts"
                    name="Security Alerts"
                    stroke="#2563eb"
                    fill="#2563eb"
                    fillOpacity={isDark ? 0.28 : 0.2}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="lg:col-span-4 bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Severity Distribution
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Breakdown across filtered incidents
              </p>
            </div>
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severityChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke={chartGridStroke} />
                  <XAxis dataKey="name" stroke={chartAxisStroke} fontSize={11} />
                  <YAxis stroke={chartAxisStroke} fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={chartTooltipStyle} />
                  <Bar
                    dataKey="count"
                    name="Incidents"
                    fill={isDark ? '#38bdf8' : '#2563eb'}
                    radius={[4, 4, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </section>

        {/* Recent Security Events Table */}
        <section className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200/80 dark:border-slate-800 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Recent Security Events
            </h2>
            <button
              type="button"
              onClick={() => onNavigatePage('logs')}
              className="text-xs font-medium text-blue-700 dark:text-sky-400 hover:underline"
            >
              View All Logs →
            </button>
          </div>
          {filteredEvents.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
              No security events recorded yet. Upload logs in Log Analysis or load Sample Data.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 text-[11px] font-medium text-slate-600 dark:text-slate-400">
                    <th className="py-2.5 px-4">Time</th>
                    <th className="py-2.5 px-4">Source</th>
                    <th className="py-2.5 px-4">Severity</th>
                    <th className="py-2.5 px-4">Summary</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  {filteredEvents.slice(0, 7).map((ev) => (
                    <tr
                      key={ev.id}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                    >
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {new Date(ev.eventTimestamp).toISOString().slice(11, 19)}
                      </td>
                      <td className="py-2.5 px-4 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {ev.source}
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <SeverityIndicator severity={ev.severity} />
                      </td>
                      <td className="py-2.5 px-4 text-slate-800 dark:text-slate-200 max-w-md truncate">
                        {ev.summary}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {/* Right Rail: Incoming Alerts Feed (Vigil-inspired live queue) */}
      <aside className="xl:col-span-3 bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl overflow-hidden flex flex-col xl:sticky xl:top-6">
        <div className="px-4 py-3.5 border-b border-slate-200/80 dark:border-slate-800 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Incoming alerts
            </h2>
            <span className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              {workspace.alerts.length} total
            </span>
          </div>

          <p className="text-[11px] text-slate-500 dark:text-slate-400">
            Newest first · select an alert to inspect or triage
          </p>

          {/* Interactive Severity Filter Tabs */}
          <div className="flex items-center gap-1 p-0.5 bg-slate-100 dark:bg-slate-800/90 border border-slate-200 dark:border-slate-700 rounded-lg">
            {(
              [
                { id: 'all', label: 'All' },
                { id: 'Critical', label: 'Crit' },
                { id: 'High', label: 'High' },
                { id: 'Medium', label: 'Med' },
                { id: 'Low', label: 'Low' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setStreamSeverity(tab.id)}
                className={`flex-1 py-1 text-[11px] font-medium rounded-md transition-colors whitespace-nowrap ${
                  streamSeverity === tab.id
                    ? 'bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <div className="divide-y divide-slate-200/80 dark:divide-slate-800 max-h-[680px] overflow-y-auto">
          {streamAlerts.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
              No incoming alerts match this severity filter.
            </div>
          ) : (
            streamAlerts.map((alert) => {
              const linkedIncident = incidentByAlertId.get(alert.id);
              return (
                <button
                  key={alert.id}
                  type="button"
                  onClick={() => {
                    if (linkedIncident) {
                      onInvestigateIncident(linkedIncident.id);
                    } else {
                      onNavigatePage('alerts');
                    }
                  }}
                  className="w-full text-left px-4 py-3 hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors block space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <SeverityIndicator severity={alert.severity} />
                    <span className="font-mono tabular-nums text-[11px] text-slate-400 dark:text-slate-500">
                      {new Date(alert.detectedAt).toISOString().slice(11, 19)}
                    </span>
                  </div>
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 line-clamp-2 leading-snug">
                    {alert.title}
                  </div>
                  <div className="flex items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                    <span className="truncate">
                      {alert.source} ·{' '}
                      <span className="font-mono text-blue-700 dark:text-sky-400">
                        {linkedIncident?.incidentCode || alert.alertCode}
                      </span>
                    </span>
                    <StatusIndicator status={alert.status} />
                  </div>
                </button>
              );
            })
          )}
        </div>

        <div className="px-4 py-3 border-t border-slate-200/80 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/50 flex items-center justify-between gap-2 text-[11px]">
          <span className="text-slate-500 dark:text-slate-400 truncate">
            Click an alert to investigate
          </span>
          <button
            type="button"
            onClick={() => onNavigatePage('alerts')}
            className="font-semibold text-blue-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
          >
            Alert queue →
          </button>
        </div>
      </aside>
    </div>
  );
}

function riskIsElevated(risk: string) {
  return risk === 'High' || risk === 'Medium';
}
