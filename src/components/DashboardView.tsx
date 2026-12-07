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
import { Database, Loader2, Trash2 } from 'lucide-react';
import { WorkspaceBootstrapResponse } from '../types/threatlens';
import { SeverityIndicator, StatusIndicator } from './StatusBadges';

interface DashboardViewProps {
  workspace: WorkspaceBootstrapResponse;
  onLoadDemo: () => Promise<void>;
  onClearDemo: () => Promise<void>;
  onNavigateIncident: (incidentId: number) => void;
  onNavigatePage: (page: string) => void;
}

export function DashboardView({
  workspace,
  onLoadDemo,
  onClearDemo,
  onNavigateIncident,
  onNavigatePage,
}: DashboardViewProps) {
  const [dateFilter, setDateFilter] = useState<'all' | '24h' | '7d'>('all');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [sourceFilter, setSourceFilter] = useState<string>('all');
  const [demoBusy, setDemoBusy] = useState(false);

  const hasDemoData = useMemo(
    () =>
      workspace.alerts.some((a) => a.isDemo) ||
      workspace.incidents.some((i) => i.isDemo),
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

  // Real DB-derived KPIs
  const totalAlerts = filteredAlerts.length;
  const criticalIncidents = filteredIncidents.filter((i) => i.severity === 'Critical').length;
  const highRiskIncidents = filteredIncidents.filter((i) => i.severity === 'High').length;
  const suspiciousIps = workspace.indicators.filter(
    (ind) =>
      ind.indicatorType === 'ip' &&
      (ind.riskLevel === 'Critical' || ind.riskLevel === 'High' || ind.riskLevel === 'Medium')
  ).length;
  const activeInvestigations = filteredIncidents.filter(
    (i) => i.status === 'Investigating' || i.status === 'Pending Approval'
  ).length;
  const resolvedIncidents = filteredIncidents.filter(
    (i) => i.status === 'Resolved' || i.status === 'Contained'
  ).length;

  // Severity distribution chart data (from actual filtered incidents)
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

  // Threat detection trends grouped by hour bucket from actual events & alerts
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

  const handleToggleDemo = async () => {
    setDemoBusy(true);
    try {
      if (hasDemoData) {
        await onClearDemo();
      } else {
        await onLoadDemo();
      }
    } finally {
      setDemoBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Demo Mode / Sample Data Control Banner */}
      <div className="bg-[#0D1320] border border-slate-800/90 rounded-xl px-5 py-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs text-cyan-400 font-medium mb-0.5">
            <span>PostgreSQL Operational Telemetry</span>
            {hasDemoData && (
              <>
                <span aria-hidden="true">·</span>
                <span className="text-amber-400">Sample Demo Data Active</span>
              </>
            )}
          </div>
          <p className="text-xs text-slate-400">
            All metrics, charts, and timelines below are computed directly from stored alerts, incidents, events, and threat indicators.
          </p>
        </div>

        <button
          type="button"
          onClick={handleToggleDemo}
          disabled={demoBusy}
          className={`inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded-lg transition-colors whitespace-nowrap shrink-0 ${
            hasDemoData
              ? 'bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700'
              : 'bg-blue-600 hover:bg-blue-500 text-white'
          }`}
        >
          {demoBusy ? (
            <Loader2 className="w-3.5 h-3.5 animate-spin" />
          ) : hasDemoData ? (
            <Trash2 className="w-3.5 h-3.5" />
          ) : (
            <Database className="w-3.5 h-3.5" />
          )}
          <span>{hasDemoData ? 'Clear Demo Sample Data' : 'Load Demo Sample Data'}</span>
        </button>
      </div>

      {/* Filters Bar */}
      <div className="bg-[#0D1320] border border-slate-800/90 rounded-xl p-4 flex flex-wrap items-center gap-3">
        <div className="text-xs font-medium text-slate-400 mr-1">Filters:</div>
        <select
          value={dateFilter}
          onChange={(e) => setDateFilter(e.target.value as 'all' | '24h' | '7d')}
          aria-label="Filter by date range"
          className="px-3 py-1.5 text-xs bg-[#060911] border border-slate-800 rounded-lg text-slate-200 focus:outline-none focus:border-cyan-500"
        >
          <option value="all">All Dates</option>
          <option value="24h">Last 24 Hours</option>
          <option value="7d">Last 7 Days</option>
        </select>

        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          aria-label="Filter by severity"
          className="px-3 py-1.5 text-xs bg-[#060911] border border-slate-800 rounded-lg text-slate-200 focus:outline-none focus:border-cyan-500"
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
          className="px-3 py-1.5 text-xs bg-[#060911] border border-slate-800 rounded-lg text-slate-200 focus:outline-none focus:border-cyan-500"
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
          className="px-3 py-1.5 text-xs bg-[#060911] border border-slate-800 rounded-lg text-slate-200 focus:outline-none focus:border-cyan-500 max-w-[220px]"
        >
          <option value="all">All Sources</option>
          {allSources.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </div>

      {/* 6 Real Metric Cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-4">
        {[
          { label: 'Total Security Alerts', value: totalAlerts, tone: 'text-slate-100' },
          { label: 'Critical Incidents', value: criticalIncidents, tone: 'text-red-400' },
          { label: 'High-Risk Incidents', value: highRiskIncidents, tone: 'text-amber-400' },
          { label: 'Suspicious IPs', value: suspiciousIps, tone: 'text-cyan-400' },
          { label: 'Active Investigations', value: activeInvestigations, tone: 'text-blue-400' },
          { label: 'Resolved / Contained', value: resolvedIncidents, tone: 'text-emerald-400' },
        ].map((kpi) => (
          <div
            key={kpi.label}
            className="bg-[#0D1320] border border-slate-800/90 rounded-xl p-4 space-y-1.5"
          >
            <div className="text-xs text-slate-400 truncate">{kpi.label}</div>
            <div className={`text-2xl font-display font-bold font-mono tabular-nums ${kpi.tone}`}>
              {kpi.value}
            </div>
          </div>
        ))}
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-8 bg-[#0D1320] border border-slate-800/90 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Threat Detection Trends
              </h2>
              <p className="text-xs text-slate-400">
                Alerts and ingested security events over time
              </p>
            </div>
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trendChartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="bucket" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0B111E',
                    borderColor: '#1e293b',
                    fontSize: '12px',
                    color: '#e2e8f0',
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="events"
                  name="Security Events"
                  stroke="#38bdf8"
                  fill="#38bdf8"
                  fillOpacity={0.18}
                />
                <Area
                  type="monotone"
                  dataKey="alerts"
                  name="Security Alerts"
                  stroke="#3b82f6"
                  fill="#3b82f6"
                  fillOpacity={0.25}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="lg:col-span-4 bg-[#0D1320] border border-slate-800/90 rounded-xl p-5 space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Incident Severity Distribution
            </h2>
            <p className="text-xs text-slate-400">
              Breakdown across filtered incidents
            </p>
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityChartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0B111E',
                    borderColor: '#1e293b',
                    fontSize: '12px',
                    color: '#e2e8f0',
                  }}
                />
                <Bar dataKey="count" name="Incidents" fill="#0ea5e9" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Recent Security Events & Investigation Activity Timeline */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-7 bg-[#0D1320] border border-slate-800/90 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800/80 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">Recent Security Events</h2>
            <button
              type="button"
              onClick={() => onNavigatePage('logs')}
              className="text-xs text-cyan-400 hover:underline"
            >
              View All Logs →
            </button>
          </div>
          {filteredEvents.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-400">
              No security events recorded yet. Upload logs in Log Analysis or load Demo Sample Data.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#060911] text-[11px] text-slate-400">
                    <th className="py-2.5 px-4">Time</th>
                    <th className="py-2.5 px-4">Source</th>
                    <th className="py-2.5 px-4">Severity</th>
                    <th className="py-2.5 px-4">Summary</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-xs">
                  {filteredEvents.slice(0, 7).map((ev) => (
                    <tr key={ev.id} className="hover:bg-[#11192B]">
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                        {new Date(ev.eventTimestamp).toISOString().slice(11, 19)}
                      </td>
                      <td className="py-2.5 px-4 text-slate-300 whitespace-nowrap">
                        {ev.source}
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <SeverityIndicator severity={ev.severity} />
                      </td>
                      <td className="py-2.5 px-4 text-slate-200 max-w-sm truncate">
                        {ev.summary}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="lg:col-span-5 bg-[#0D1320] border border-slate-800/90 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800/80 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">
              Investigation Activity Timeline
            </h2>
            <button
              type="button"
              onClick={() => onNavigatePage('incidents')}
              className="text-xs text-cyan-400 hover:underline"
            >
              Incidents →
            </button>
          </div>
          <div className="divide-y divide-slate-800/70 max-h-80 overflow-y-auto">
            {filteredIncidents.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-400">
                No incidents recorded yet. Ingest an alert or load Demo Sample Data.
              </div>
            ) : (
              filteredIncidents.slice(0, 8).map((inc) => (
                <button
                  key={inc.id}
                  type="button"
                  onClick={() => onNavigateIncident(inc.id)}
                  className="w-full text-left px-5 py-3 hover:bg-[#11192B] transition-colors block"
                >
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <span className="font-mono text-xs text-cyan-400">
                      {inc.incidentCode}
                    </span>
                    <StatusIndicator status={inc.status} />
                  </div>
                  <div className="text-xs font-medium text-slate-200 truncate">
                    {inc.title}
                  </div>
                  <div className="flex items-center gap-2 text-[11px] text-slate-500 mt-1">
                    <SeverityIndicator severity={inc.severity} />
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">
                      {new Date(inc.updatedAt).toISOString().replace('T', ' ').slice(0, 16)}
                    </span>
                  </div>
                </button>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
