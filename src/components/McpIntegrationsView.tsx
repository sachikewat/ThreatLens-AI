import React, { useState } from 'react';
import { Loader2, Play, Server, ShieldAlert, ShieldCheck } from 'lucide-react';
import { McpToolConfig, WorkspaceBootstrapResponse } from '../types/threatlens';
import { StatusIndicator } from './StatusBadges';

interface McpIntegrationsViewProps {
  workspace: WorkspaceBootstrapResponse;
  onUpdateMcp: (
    mcpId: number,
    patch: { enabled?: boolean; tools?: McpToolConfig[] }
  ) => Promise<void>;
  onTestMcp: (
    toolName: string,
    args: Record<string, unknown>,
    sampleMode: boolean
  ) => Promise<unknown>;
}

export function McpIntegrationsView({
  workspace,
  onUpdateMcp,
  onTestMcp,
}: McpIntegrationsViewProps) {
  const isAdmin = workspace.user.role === 'Admin';
  const [busyId, setBusyId] = useState<number | null>(null);
  const [toolName, setToolName] = useState('lookup_threat_intel');
  const [argsText, setArgsText] = useState('{"indicator":"185.220.101.47"}');
  const [testing, setTesting] = useState(false);
  const [testOutput, setTestOutput] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const toggleServer = async (id: number, current: boolean) => {
    setBusyId(id);
    setError(null);
    try {
      await onUpdateMcp(id, { enabled: !current });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update MCP server.');
    } finally {
      setBusyId(null);
    }
  };

  const toggleTool = async (
    serverId: number,
    tools: McpToolConfig[],
    targetToolName: string
  ) => {
    setBusyId(serverId);
    setError(null);
    try {
      const updatedTools = tools.map((t) =>
        t.name === targetToolName ? { ...t, enabled: !t.enabled } : t
      );
      await onUpdateMcp(serverId, { tools: updatedTools });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to toggle MCP tool.');
    } finally {
      setBusyId(null);
    }
  };

  const handleRunTest = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setTesting(true);
    try {
      const parsedArgs = argsText.trim()
        ? (JSON.parse(argsText) as Record<string, unknown>)
        : {};
      const result = await onTestMcp(
        toolName,
        parsedArgs,
        workspace.incidents.some((i) => i.isSample)
      );
      setTestOutput(JSON.stringify(result, null, 2));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'MCP test failed.');
    } finally {
      setTesting(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            MCP Integrations & Tool Security Boundaries
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Model Context Protocol server registry enforcing strict separation between read-only intelligence/log tools and human-gated containment actions. Untrusted tool outputs are isolated from system instructions.
          </p>
        </div>
        <span className="text-xs text-slate-600 dark:text-slate-400">
          {isAdmin ? 'Admin Permissions Active' : 'Read-Only View (Admin required to toggle)'}
        </span>
      </div>

      {error && (
        <div className="p-3 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-lg text-xs text-red-800 dark:text-red-300">
          {error}
        </div>
      )}

      {/* MCP Server Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {workspace.mcpIntegrations.map((srv) => (
          <div
            key={srv.id}
            className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-4"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <Server className="w-4 h-4 text-blue-600 dark:text-sky-400" />
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {srv.name}
                  </h2>
                  <StatusIndicator status={srv.status} />
                </div>
                <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  {srv.endpoint} · {srv.transport}
                </div>
              </div>

              <button
                type="button"
                disabled={!isAdmin || busyId === srv.id}
                onClick={() => toggleServer(srv.id, srv.enabled)}
                className={`px-3 py-1.5 text-xs font-semibold rounded-lg border transition-colors disabled:opacity-50 ${
                  srv.enabled
                    ? 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800 hover:bg-emerald-100 dark:hover:bg-emerald-900/60'
                    : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border-slate-300 dark:border-slate-700 hover:bg-slate-200 dark:hover:bg-slate-700'
                }`}
              >
                {srv.enabled ? 'Enabled' : 'Disabled'}
              </button>
            </div>

            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              {srv.description}
            </p>

            <div className="flex items-center gap-2 text-xs">
              {srv.permissionMode === 'read_only' ? (
                <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400 font-medium">
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>Read-Only Telemetry Scope</span>
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 text-amber-700 dark:text-amber-400 font-medium">
                  <ShieldAlert className="w-3.5 h-3.5" />
                  <span>Action-Capable (Mandatory Human Approval Gate)</span>
                </span>
              )}
            </div>

            <div className="space-y-2 pt-2 border-t border-slate-200 dark:border-slate-800">
              <div className="text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                Discovered Tools ({srv.tools.length})
              </div>
              {srv.tools.map((t) => (
                <div
                  key={t.name}
                  className="p-3 bg-slate-50 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg flex items-start justify-between gap-3 text-xs"
                >
                  <div className="space-y-0.5">
                    <div className="font-mono font-medium text-blue-700 dark:text-sky-400">
                      {t.name}
                    </div>
                    <div className="text-slate-600 dark:text-slate-400">{t.description}</div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">
                      Permission: {t.permission}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={!isAdmin || busyId === srv.id}
                    onClick={() => toggleTool(srv.id, srv.tools, t.name)}
                    className={`px-2.5 py-1 text-[11px] font-medium rounded border shrink-0 disabled:opacity-50 ${
                      t.enabled
                        ? 'bg-blue-50 dark:bg-sky-500/15 text-blue-700 dark:text-sky-300 border-blue-200 dark:border-sky-500/30'
                        : 'bg-white dark:bg-slate-950 text-slate-500 dark:text-slate-400 border-slate-300 dark:border-slate-700'
                    }`}
                  >
                    {t.enabled ? 'Active' : 'Off'}
                  </button>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>

      {/* Read-Only Tool Testbench */}
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            MCP Read-Only Tool Testbench
          </h2>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Verify discovered read-only tools directly. Containment tools cannot be executed here and require human authorization in the Approval Center.
          </p>
        </div>

        <form onSubmit={handleRunTest} className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <select
            value={toolName}
            onChange={(e) => setToolName(e.target.value)}
            aria-label="Select read-only MCP tool"
            className="md:col-span-4 px-3 py-2 text-xs font-mono bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
          >
            <option value="lookup_threat_intel">lookup_threat_intel</option>
            <option value="extract_indicators">extract_indicators</option>
            <option value="query_security_logs">query_security_logs</option>
            <option value="correlate_related_events">correlate_related_events</option>
          </select>

          <input
            type="text"
            value={argsText}
            onChange={(e) => setArgsText(e.target.value)}
            placeholder='{"indicator":"185.220.101.47"}'
            className="md:col-span-6 px-3 py-2 text-xs font-mono bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500"
          />

          <button
            type="submit"
            disabled={testing}
            className="md:col-span-2 inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded-lg transition-colors"
          >
            {testing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
            <span>Invoke Tool</span>
          </button>
        </form>

        {testOutput && (
          <pre className="p-3.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-[11px] font-mono text-slate-800 dark:text-slate-200 overflow-x-auto max-h-64">
            {testOutput}
          </pre>
        )}
      </div>
    </div>
  );
}
