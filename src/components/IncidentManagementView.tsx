import React, { useEffect, useMemo, useState } from 'react';
import { FileCheck2, Loader2, MessageSquarePlus, Play } from 'lucide-react';
import { IncidentStatus, WorkspaceBootstrapResponse } from '../types/threatlens';
import { SeverityIndicator, StatusIndicator } from './StatusBadges';

interface IncidentManagementViewProps {
  workspace: WorkspaceBootstrapResponse;
  selectedIncidentId: number | null;
  onSelectIncident: (id: number) => void;
  onUpdateIncident: (
    incidentId: number,
    patch: { status?: IncidentStatus; assignedAnalyst?: string; newNote?: string }
  ) => Promise<void>;
  onLaunchInvestigation: (incidentId: number) => void;
  onGenerateReport: (incidentId: number) => Promise<void>;
}

const ALL_STATUSES: IncidentStatus[] = [
  'New',
  'Investigating',
  'Pending Approval',
  'Contained',
  'Resolved',
  'False Positive',
];

export function IncidentManagementView({
  workspace,
  selectedIncidentId,
  onSelectIncident,
  onUpdateIncident,
  onLaunchInvestigation,
  onGenerateReport,
}: IncidentManagementViewProps) {
  const selected = useMemo(
    () =>
      workspace.incidents.find((i) => i.id === selectedIncidentId) ||
      workspace.incidents[0] ||
      null,
    [workspace.incidents, selectedIncidentId]
  );

  const [status, setStatus] = useState<IncidentStatus>(selected?.status || 'New');
  const [analyst, setAnalyst] = useState(selected?.assignedAnalyst || '');
  const [newNote, setNewNote] = useState('');
  const [saving, setSaving] = useState(false);
  const [reporting, setReporting] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  useEffect(() => {
    if (selected) {
      setStatus(selected.status);
      setAnalyst(selected.assignedAnalyst);
    }
  }, [selected?.id, selected?.status, selected?.assignedAnalyst]);

  const relatedIndicators = useMemo(
    () =>
      selected
        ? workspace.indicators.filter((ind) => ind.incidentId === selected.id)
        : [],
    [workspace.indicators, selected]
  );

  const relatedEvents = useMemo(
    () =>
      selected
        ? workspace.events.filter((ev) => ev.incidentId === selected.id)
        : [],
    [workspace.events, selected]
  );

  const relatedMitre = useMemo(
    () =>
      selected
        ? workspace.mitreTechniques.filter((m) => m.incidentId === selected.id)
        : [],
    [workspace.mitreTechniques, selected]
  );

  const handleSaveChanges = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected) return;
    setSaving(true);
    setFeedback(null);
    try {
      await onUpdateIncident(selected.id, {
        status,
        assignedAnalyst: analyst.trim() || selected.assignedAnalyst,
        newNote: newNote.trim() || undefined,
      });
      setNewNote('');
      setFeedback('Incident updated in PostgreSQL.');
    } finally {
      setSaving(false);
    }
  };

  const handleGenerateReport = async () => {
    if (!selected) return;
    setReporting(true);
    setFeedback(null);
    try {
      await onGenerateReport(selected.id);
      setFeedback('Investigation report compiled and saved to Reports.');
    } finally {
      setReporting(false);
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
      {/* Incident List */}
      <div className="lg:col-span-4 bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-4 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <h1 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Incidents
          </h1>
          <span className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
            {workspace.incidents.length}
          </span>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-[700px] overflow-y-auto">
          {workspace.incidents.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
              No incidents recorded. Create a Security Alert or correlate events to open an incident.
            </div>
          ) : (
            workspace.incidents.map((inc) => (
              <button
                key={inc.id}
                type="button"
                onClick={() => onSelectIncident(inc.id)}
                className={`w-full text-left p-4 transition-colors block ${
                  selected?.id === inc.id
                    ? 'bg-blue-50/80 dark:bg-sky-500/15'
                    : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-1">
                  <span className="font-mono text-xs font-medium text-blue-700 dark:text-sky-400">
                    {inc.incidentCode}
                  </span>
                  <SeverityIndicator severity={inc.severity} />
                </div>
                <div className="text-xs font-medium text-slate-900 dark:text-slate-100 line-clamp-2 mb-1.5">
                  {inc.title}
                </div>
                <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                  <StatusIndicator status={inc.status} />
                  <span className="truncate max-w-[120px]">{inc.assignedAnalyst}</span>
                </div>
              </button>
            ))
          )}
        </div>
      </div>

      {/* Incident Detail Pane */}
      <div className="lg:col-span-8 space-y-5">
        {selected ? (
          <>
            <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-1 flex-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
                    <span className="font-mono font-medium text-blue-700 dark:text-sky-400">
                      {selected.incidentCode}
                    </span>
                    <span aria-hidden="true">·</span>
                    <SeverityIndicator severity={selected.severity} />
                    <span aria-hidden="true">·</span>
                    <StatusIndicator status={selected.status} />
                    <span aria-hidden="true">·</span>
                    <span>{selected.source}</span>
                  </div>
                  <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                    {selected.title}
                  </h2>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => onLaunchInvestigation(selected.id)}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors"
                  >
                    <Play className="w-3.5 h-3.5" />
                    <span>AI Investigate</span>
                  </button>
                  <button
                    type="button"
                    disabled={reporting}
                    onClick={handleGenerateReport}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-800 dark:text-slate-200 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 border border-slate-300 dark:border-slate-700 rounded-lg transition-colors"
                  >
                    {reporting ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <FileCheck2 className="w-3.5 h-3.5 text-blue-600 dark:text-sky-400" />
                    )}
                    <span>Compile Report</span>
                  </button>
                </div>
              </div>

              <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                {selected.description}
              </p>

              <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 pt-3 border-t border-slate-200 dark:border-slate-800 text-xs">
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Created</div>
                  <div className="font-mono text-slate-800 dark:text-slate-200">
                    {new Date(selected.createdAt).toISOString().replace('T', ' ').slice(0, 19)} UTC
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Last Updated</div>
                  <div className="font-mono text-slate-800 dark:text-slate-200">
                    {new Date(selected.updatedAt).toISOString().replace('T', ' ').slice(0, 19)} UTC
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Classification</div>
                  <div className="text-slate-900 dark:text-slate-100">
                    {selected.isSample ? 'Sample Incident' : 'Live Incident'}
                  </div>
                </div>
              </div>

              {feedback && (
                <div className="p-3 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800 rounded-lg text-xs text-emerald-900 dark:text-emerald-300">
                  {feedback}
                </div>
              )}
            </div>

            {/* Workflow Status, Assignee & Investigation Notes */}
            <form
              onSubmit={handleSaveChanges}
              className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-4"
            >
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Lifecycle Control & Analyst Notes
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Incident Status
                  </label>
                  <select
                    value={status}
                    onChange={(e) => setStatus(e.target.value as IncidentStatus)}
                    className="w-full px-3 py-2 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
                  >
                    {ALL_STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Assigned Analyst
                  </label>
                  <input
                    type="text"
                    value={analyst}
                    onChange={(e) => setAnalyst(e.target.value)}
                    className="w-full px-3 py-2 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
                  />
                </div>
              </div>

              <div>
                <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Add Investigation Note
                </label>
                <textarea
                  rows={2}
                  value={newNote}
                  onChange={(e) => setNewNote(e.target.value)}
                  placeholder="Document triage findings, containment rationale, or escalation notes..."
                  className="w-full px-3 py-2 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500"
                />
              </div>

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={saving}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded-lg transition-colors"
                >
                  {saving ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <MessageSquarePlus className="w-3.5 h-3.5" />
                  )}
                  <span>Save Incident Changes</span>
                </button>
              </div>

              {selected.notes && selected.notes.length > 0 && (
                <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2">
                  <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Investigation Notes ({selected.notes.length})
                  </div>
                  {selected.notes.map((n) => (
                    <div
                      key={n.id}
                      className="p-3 bg-slate-50 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg text-xs space-y-1"
                    >
                      <div className="flex justify-between text-[11px] text-slate-500 dark:text-slate-400">
                        <span className="font-medium text-blue-700 dark:text-sky-400">
                          {n.author}
                        </span>
                        <span className="font-mono">
                          {new Date(n.createdAt).toISOString().replace('T', ' ').slice(0, 19)}
                        </span>
                      </div>
                      <p className="text-slate-800 dark:text-slate-200">{n.content}</p>
                    </div>
                  ))}
                </div>
              )}
            </form>

            {/* Associated Indicators, Events & MITRE */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-3">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Associated Indicators ({relatedIndicators.length})
                </h3>
                {relatedIndicators.length === 0 ? (
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    No linked indicators yet.
                  </p>
                ) : (
                  <div className="space-y-2">
                    {relatedIndicators.map((ind) => (
                      <div
                        key={ind.id}
                        className="flex items-center justify-between p-2.5 bg-slate-50 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg text-xs"
                      >
                        <span className="font-mono font-medium text-blue-700 dark:text-sky-400 truncate">
                          {ind.indicatorValue}
                        </span>
                        <SeverityIndicator severity={ind.riskLevel} />
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-3">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Mapped MITRE ATT&CK ({relatedMitre.length})
                </h3>
                {relatedMitre.length === 0 ? (
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    No techniques mapped yet.
                  </p>
                ) : (
                  <div className="space-y-2">
                    {relatedMitre.map((m) => (
                      <div
                        key={m.id}
                        className="p-2.5 bg-slate-50 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg text-xs"
                      >
                        <div className="font-mono font-medium text-blue-700 dark:text-sky-400">
                          {m.techniqueId} · {m.techniqueName}
                        </div>
                        <div className="text-[11px] text-slate-600 dark:text-slate-400 mt-0.5">
                          {m.tactic}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Correlated Security Events ({relatedEvents.length})
              </h3>
              {relatedEvents.length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  No security events linked to this incident yet.
                </p>
              ) : (
                <div className="space-y-2">
                  {relatedEvents.map((ev) => (
                    <div
                      key={ev.id}
                      className="p-3 bg-slate-50 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg text-xs space-y-1"
                    >
                      <div className="flex items-center justify-between text-[11px] text-slate-600 dark:text-slate-400">
                        <span className="font-mono font-medium text-blue-700 dark:text-sky-400">
                          {ev.eventCode} · {ev.source}
                        </span>
                        <span className="font-mono">
                          {new Date(ev.eventTimestamp).toISOString().replace('T', ' ').slice(0, 19)}
                        </span>
                      </div>
                      <div className="text-slate-800 dark:text-slate-200">{ev.summary}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </>
        ) : (
          <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-10 text-center text-xs text-slate-500 dark:text-slate-400">
            Select an incident from the left list.
          </div>
        )}
      </div>
    </div>
  );
}
