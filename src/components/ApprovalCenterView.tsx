import { useMemo, useState } from 'react';
import { Check, Loader2, ShieldAlert, X } from 'lucide-react';
import { WorkspaceBootstrapResponse } from '../types/threatlens';
import { SeverityIndicator, StatusIndicator } from './StatusBadges';

interface ApprovalCenterViewProps {
  workspace: WorkspaceBootstrapResponse;
  onDecideApproval: (
    approvalId: number,
    decision: 'Approved' | 'Rejected',
    decisionNote: string
  ) => Promise<void>;
  onNavigateIncident: (incidentId: number) => void;
}

export function ApprovalCenterView({
  workspace,
  onDecideApproval,
  onNavigateIncident,
}: ApprovalCenterViewProps) {
  const [notes, setNotes] = useState<Record<number, string>>({});
  const [busyId, setBusyId] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  const pending = useMemo(
    () => workspace.approvals.filter((a) => a.status === 'Pending'),
    [workspace.approvals]
  );

  const history = useMemo(
    () => workspace.approvals.filter((a) => a.status !== 'Pending'),
    [workspace.approvals]
  );

  const handleDecision = async (id: number, decision: 'Approved' | 'Rejected') => {
    setBusyId(id);
    setError(null);
    try {
      await onDecideApproval(id, decision, notes[id] || '');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Approval decision failed.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-5">
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            Human Approval Center
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Human-Controlled Response Gate: The AI agent cannot block IPs, isolate hosts, disable accounts, or modify firewall rules without explicit analyst authorization. Approved actions run in safe simulation mode.
          </p>
        </div>
        <div className="text-xs font-mono tabular-nums font-semibold text-amber-700 dark:text-amber-400">
          {pending.length} Pending Gate(s)
        </div>
      </div>

      {error && (
        <div className="p-3 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-lg text-xs text-red-800 dark:text-red-300">
          {error}
        </div>
      )}

      {/* Pending Approvals */}
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-amber-700 dark:text-amber-400" />
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Pending Protective Action Requests ({pending.length})
          </h2>
        </div>

        {pending.length === 0 ? (
          <div className="py-10 text-center text-xs text-slate-500 dark:text-slate-400">
            No pending human approval requests. Run an autonomous AI investigation or load Sample Data to review staged response actions.
          </div>
        ) : (
          <div className="space-y-4">
            {pending.map((apr) => (
              <div
                key={apr.id}
                className="bg-slate-50 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="font-mono font-medium text-blue-700 dark:text-sky-400">
                        {apr.requestCode}
                      </span>
                      <span aria-hidden="true" className="text-slate-400 dark:text-slate-600">
                        ·
                      </span>
                      <button
                        type="button"
                        onClick={() => onNavigateIncident(apr.incidentId)}
                        className="font-mono font-medium text-blue-700 dark:text-sky-400 hover:underline"
                      >
                        {apr.incidentCode || `INC#${apr.incidentId}`}
                      </button>
                      <span aria-hidden="true" className="text-slate-400 dark:text-slate-600">
                        ·
                      </span>
                      <SeverityIndicator severity={apr.riskLevel} />
                      <span aria-hidden="true" className="text-slate-400 dark:text-slate-600">
                        ·
                      </span>
                      <StatusIndicator status={apr.status} />
                    </div>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {apr.proposedAction}
                    </h3>
                  </div>
                  <span className="font-mono text-xs text-slate-800 dark:text-slate-200 bg-white dark:bg-slate-950 px-2.5 py-1 rounded border border-slate-300 dark:border-slate-700">
                    Target: {apr.target}
                  </span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
                  <div>
                    <div className="text-[11px] font-semibold text-slate-600 dark:text-slate-400 mb-1">
                      Reason
                    </div>
                    <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
                      {apr.reason}
                    </p>
                  </div>
                  <div>
                    <div className="text-[11px] font-semibold text-slate-600 dark:text-slate-400 mb-1">
                      Supporting Evidence
                    </div>
                    <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
                      {apr.supportingEvidence}
                    </p>
                  </div>
                  <div>
                    <div className="text-[11px] font-semibold text-slate-600 dark:text-slate-400 mb-1">
                      Expected Operational Impact
                    </div>
                    <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
                      {apr.expectedImpact}
                    </p>
                  </div>
                </div>

                <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center gap-3">
                  <input
                    type="text"
                    value={notes[apr.id] || ''}
                    onChange={(e) =>
                      setNotes((prev) => ({ ...prev, [apr.id]: e.target.value }))
                    }
                    placeholder="Optional analyst authorization note..."
                    className="flex-1 px-3 py-2 text-xs bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500"
                  />
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      disabled={busyId === apr.id}
                      onClick={() => handleDecision(apr.id, 'Rejected')}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/50 hover:bg-red-100 dark:hover:bg-red-900/50 border border-red-200 dark:border-red-900 rounded-lg transition-colors"
                    >
                      <X className="w-3.5 h-3.5" />
                      <span>Reject</span>
                    </button>
                    <button
                      type="button"
                      disabled={busyId === apr.id}
                      onClick={() => handleDecision(apr.id, 'Approved')}
                      className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 rounded-lg transition-colors"
                    >
                      {busyId === apr.id ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Check className="w-3.5 h-3.5" />
                      )}
                      <span>Approve Containment</span>
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Decision Audit History */}
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Approval Decision History ({history.length})
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 text-[11px] font-medium text-slate-600 dark:text-slate-400">
                <th className="py-3 px-4">Request</th>
                <th className="py-3 px-4">Action & Target</th>
                <th className="py-3 px-4">Decision</th>
                <th className="py-3 px-4">Analyst</th>
                <th className="py-3 px-4">Result & Note</th>
                <th className="py-3 px-4">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {history.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-500 dark:text-slate-400">
                    No decided approval requests recorded yet.
                  </td>
                </tr>
              ) : (
                history.map((h) => (
                  <tr
                    key={h.id}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                  >
                    <td className="py-3 px-4 font-mono font-medium text-blue-700 dark:text-sky-400 whitespace-nowrap">
                      {h.requestCode}
                    </td>
                    <td className="py-3 px-4 text-slate-900 dark:text-slate-100">
                      <div className="font-medium">{h.proposedAction}</div>
                      <div className="font-mono text-[11px] text-slate-600 dark:text-slate-400">
                        {h.target}
                      </div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <StatusIndicator status={h.status} />
                    </td>
                    <td className="py-3 px-4 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {h.decidedBy || '—'}
                    </td>
                    <td className="py-3 px-4 text-slate-700 dark:text-slate-300 max-w-sm">
                      <div className="truncate">{h.actionResult}</div>
                      {h.decisionNote && (
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                          Note: {h.decisionNote}
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {h.decidedAt
                        ? new Date(h.decidedAt).toISOString().replace('T', ' ').slice(0, 19)
                        : '—'}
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
