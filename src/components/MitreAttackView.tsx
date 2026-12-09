import { useMemo, useState } from 'react';
import { BookOpen, Search, Shield } from 'lucide-react';
import { WorkspaceBootstrapResponse } from '../types/threatlens';

interface MitreAttackViewProps {
  workspace: WorkspaceBootstrapResponse;
  onNavigateIncident: (incidentId: number) => void;
}

export function MitreAttackView({
  workspace,
  onNavigateIncident,
}: MitreAttackViewProps) {
  const [search, setSearch] = useState('');
  const [tacticFilter, setTacticFilter] = useState('all');

  const incidentMappings = useMemo(
    () => workspace.mitreTechniques.filter((m) => m.incidentId !== null),
    [workspace.mitreTechniques]
  );

  const catalogEntries = useMemo(
    () => workspace.mitreTechniques.filter((m) => m.isCatalogSeed),
    [workspace.mitreTechniques]
  );

  const allTactics = useMemo(() => {
    const s = new Set<string>();
    workspace.mitreTechniques.forEach((m) => s.add(m.tactic));
    return Array.from(s);
  }, [workspace.mitreTechniques]);

  const incidentMap = useMemo(
    () => new Map(workspace.incidents.map((i) => [i.id, i])),
    [workspace.incidents]
  );

  const filterList = <T extends (typeof workspace.mitreTechniques)[number]>(items: T[]) => {
    const q = search.toLowerCase().trim();
    return items.filter((m) => {
      if (tacticFilter !== 'all' && m.tactic !== tacticFilter) return false;
      if (!q) return true;
      return (
        m.techniqueId.toLowerCase().includes(q) ||
        m.techniqueName.toLowerCase().includes(q) ||
        m.tactic.toLowerCase().includes(q) ||
        (m.supportingEvidence || '').toLowerCase().includes(q)
      );
    });
  };

  const filteredMappings = useMemo(() => filterList(incidentMappings), [incidentMappings, search, tacticFilter]);
  const filteredCatalog = useMemo(() => filterList(catalogEntries), [catalogEntries, search, tacticFilter]);

  return (
    <div className="space-y-5">
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            MITRE ATT&CK Evidence Mapping & Knowledge Base
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Techniques mapped to incidents strictly when supported by observed evidence, paired with detection guidance.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search T-code, technique, evidence..."
              className="pl-8 pr-3 py-1.5 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500"
            />
          </div>
          <select
            value={tacticFilter}
            onChange={(e) => setTacticFilter(e.target.value)}
            aria-label="Filter by MITRE tactic"
            className="px-3 py-1.5 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-800 dark:text-slate-200"
          >
            <option value="all">All Tactics</option>
            {allTactics.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Evidence-Backed Incident Mappings */}
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-blue-600 dark:text-sky-400" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Evidence-Backed Incident Mappings ({filteredMappings.length})
            </h2>
          </div>
        </div>

        {filteredMappings.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-500 dark:text-slate-400">
            No incident-level MITRE ATT&CK mappings recorded yet. Run an autonomous AI investigation or load Sample Data.
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {filteredMappings.map((m) => {
              const inc = m.incidentId ? incidentMap.get(m.incidentId) : undefined;
              return (
                <div
                  key={m.id}
                  className="bg-slate-50 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg p-4 space-y-2.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-semibold text-blue-700 dark:text-sky-400">
                        {m.techniqueId}
                      </span>
                      <span className="font-semibold text-slate-900 dark:text-slate-100">
                        {m.techniqueName}
                      </span>
                    </div>
                    <span className="text-[11px] font-medium text-sky-700 dark:text-sky-400">
                      {m.tactic}
                    </span>
                  </div>

                  <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                    {m.description}
                  </p>

                  <div className="p-2.5 bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded text-xs space-y-1">
                    <div className="text-[11px] font-semibold text-slate-600 dark:text-slate-400">
                      Supporting Evidence (Confidence: {m.confidence})
                    </div>
                    <p className="text-slate-800 dark:text-slate-200">
                      {m.supportingEvidence || 'Linked via AI investigation telemetry.'}
                    </p>
                  </div>

                  <div className="text-xs text-slate-600 dark:text-slate-400">
                    <span className="font-semibold text-slate-800 dark:text-slate-200">
                      Detection Guidance:{' '}
                    </span>
                    {m.detectionRecommendations}
                  </div>

                  {inc && (
                    <div className="pt-2 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs">
                      <span className="text-slate-600 dark:text-slate-400 truncate">
                        Incident: {inc.incidentCode} · {inc.title}
                      </span>
                      <button
                        type="button"
                        onClick={() => onNavigateIncident(inc.id)}
                        className="font-medium text-blue-700 dark:text-sky-400 hover:underline whitespace-nowrap ml-2"
                      >
                        Open Incident →
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Reference Catalog */}
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex items-center gap-2">
          <BookOpen className="w-4 h-4 text-slate-500 dark:text-slate-400" />
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Supported MITRE ATT&CK Reference Catalog ({filteredCatalog.length})
          </h2>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 text-[11px] font-medium text-slate-600 dark:text-slate-400">
                <th className="py-2.5 px-4">Technique ID</th>
                <th className="py-2.5 px-4">Technique Name</th>
                <th className="py-2.5 px-4">Tactic</th>
                <th className="py-2.5 px-4">Description</th>
                <th className="py-2.5 px-4">Detection Recommendations</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {filteredCatalog.map((c) => (
                <tr
                  key={c.id}
                  className="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                >
                  <td className="py-3 px-4 font-mono font-medium text-blue-700 dark:text-sky-400 whitespace-nowrap">
                    {c.techniqueId}
                  </td>
                  <td className="py-3 px-4 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                    {c.techniqueName}
                  </td>
                  <td className="py-3 px-4 font-medium text-sky-700 dark:text-sky-400 whitespace-nowrap">
                    {c.tactic}
                  </td>
                  <td className="py-3 px-4 text-slate-700 dark:text-slate-300 max-w-sm">
                    {c.description}
                  </td>
                  <td className="py-3 px-4 text-slate-600 dark:text-slate-400 max-w-sm">
                    {c.detectionRecommendations}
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
