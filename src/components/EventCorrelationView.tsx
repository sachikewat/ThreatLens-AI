import React, { useMemo, useState } from 'react';
import { GitMerge, Loader2, Search } from 'lucide-react';
import { WorkspaceBootstrapResponse } from '../types/threatlens';
import { SeverityIndicator } from './StatusBadges';

interface EventCorrelationViewProps {
  workspace: WorkspaceBootstrapResponse;
  onCorrelateEvents: (payload: { eventIds: number[]; title: string }) => Promise<void>;
}

export function EventCorrelationView({
  workspace,
  onCorrelateEvents,
}: EventCorrelationViewProps) {
  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [incidentTitle, setIncidentTitle] = useState('');
  const [filterText, setFilterText] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const filteredEvents = useMemo(() => {
    const q = filterText.toLowerCase().trim();
    if (!q) return workspace.events;
    return workspace.events.filter(
      (e) =>
        (e.srcIp || '').toLowerCase().includes(q) ||
        (e.dstIp || '').toLowerCase().includes(q) ||
        (e.host || '').toLowerCase().includes(q) ||
        (e.username || '').toLowerCase().includes(q) ||
        e.summary.toLowerCase().includes(q) ||
        e.source.toLowerCase().includes(q)
    );
  }, [workspace.events, filterText]);

  const toggleId = (id: number) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const handleSelectMatching = () => {
    setSelectedIds(filteredEvents.map((e) => e.id));
  };

  const handleCorrelate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);
    if (selectedIds.length === 0) {
      setError('Select at least one security event to correlate into an incident.');
      return;
    }
    setSubmitting(true);
    try {
      await onCorrelateEvents({
        eventIds: selectedIds,
        title: incidentTitle.trim() || `Correlated Security Cluster (${selectedIds.length} events)`,
      });
      setSuccessMsg(`Correlated ${selectedIds.length} events into a unified investigation incident.`);
      setSelectedIds([]);
      setIncidentTitle('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Event correlation failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-4">
        <div>
          <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            Event Correlation Engine
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Filter events across Authentication, Network, Firewall, and Server telemetry and merge related records into a single incident for autonomous AI investigation.
          </p>
        </div>

        <form onSubmit={handleCorrelate} className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <input
            type="text"
            value={incidentTitle}
            onChange={(e) => setIncidentTitle(e.target.value)}
            placeholder="Unified Incident Title (e.g. Multi-stage SSH Brute Force & DNS Exfil)"
            className="md:col-span-7 px-3.5 py-2 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-blue-600"
          />
          <button
            type="button"
            onClick={handleSelectMatching}
            className="md:col-span-2 px-3 py-2 text-xs font-medium bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-lg transition-colors"
          >
            Select Filtered ({filteredEvents.length})
          </button>
          <button
            type="submit"
            disabled={submitting || selectedIds.length === 0}
            className="md:col-span-3 inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded-lg transition-colors"
          >
            {submitting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <GitMerge className="w-3.5 h-3.5" />}
            <span>Correlate {selectedIds.length} Event(s)</span>
          </button>
        </form>

        {error && (
          <div className="p-3 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-lg text-xs text-red-800 dark:text-red-300">
            {error}
          </div>
        )}
        {successMsg && (
          <div className="p-3 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800 rounded-lg text-xs text-emerald-900 dark:text-emerald-300">
            {successMsg}
          </div>
        )}
      </div>

      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Select Security Events to Correlate
          </div>
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              placeholder="Filter by IP, host, user..."
              className="pl-8 pr-3 py-1.5 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 text-[11px] font-medium text-slate-600 dark:text-slate-400">
                <th className="py-3 px-4 w-10">Pick</th>
                <th className="py-3 px-4">Event ID</th>
                <th className="py-3 px-4">Group / Incident</th>
                <th className="py-3 px-4">Source</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">IP / Host</th>
                <th className="py-3 px-4">Summary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {filteredEvents.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-slate-500 dark:text-slate-400">
                    No security events available. Upload logs or load Sample Data first.
                  </td>
                </tr>
              ) : (
                filteredEvents.map((ev) => {
                  const checked = selectedIds.includes(ev.id);
                  return (
                    <tr
                      key={ev.id}
                      onClick={() => toggleId(ev.id)}
                      className={`cursor-pointer transition-colors ${
                        checked
                          ? 'bg-blue-50/80 dark:bg-sky-500/15'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                      }`}
                    >
                      <td className="py-3 px-4">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleId(ev.id)}
                          onClick={(e) => e.stopPropagation()}
                          aria-label={`Select ${ev.eventCode}`}
                          className="rounded border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-blue-600"
                        />
                      </td>
                      <td className="py-3 px-4 font-mono font-medium text-blue-700 dark:text-sky-400 whitespace-nowrap">
                        {ev.eventCode}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {ev.correlationGroup || (ev.incidentId ? `INC#${ev.incidentId}` : 'Unassigned')}
                      </td>
                      <td className="py-3 px-4 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {ev.source}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <SeverityIndicator severity={ev.severity} />
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {ev.srcIp || '—'} · {ev.host || '—'}
                      </td>
                      <td className="py-3 px-4 text-slate-800 dark:text-slate-200 max-w-md truncate">
                        {ev.summary}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
