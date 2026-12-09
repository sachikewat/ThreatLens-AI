import React, { useEffect, useMemo, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Loader2,
  MessageSquare,
  Play,
  Send,
  Terminal,
} from 'lucide-react';
import {
  InvestigationEvidenceRecord,
  WorkspaceBootstrapResponse,
} from '../types/threatlens';
import { SeverityIndicator, StatusIndicator } from './StatusBadges';

interface AiInvestigationViewProps {
  workspace: WorkspaceBootstrapResponse;
  selectedIncidentId: number | null;
  onSelectIncident: (id: number) => void;
  onRunInvestigation: (incidentId: number, sampleMode: boolean) => Promise<void>;
  streamingIncidentId: number | null;
  livePhase: string;
  liveEvidence: InvestigationEvidenceRecord[];
  onChatSubmit: (
    message: string,
    history: { role: 'user' | 'assistant'; content: string }[],
    incidentId?: number,
    sampleMode?: boolean
  ) => Promise<{
    reply: string;
    toolTrace: {
      toolServer: string;
      toolName: string;
      args: Record<string, unknown>;
      result: Record<string, unknown>;
    }[];
  }>;
  pendingPrompt?: string | null;
  onConsumePendingPrompt?: () => void;
}

const EXAMPLE_QUESTIONS = [
  'Investigate IP address 8.8.8.8.',
  'Analyse suspicious network activity in recent logs.',
  'Find repeated failed login attempts.',
  'Identify related MITRE ATT&CK techniques.',
  'Generate an incident summary and recommendations.',
];

export function AiInvestigationView({
  workspace,
  selectedIncidentId,
  onSelectIncident,
  onRunInvestigation,
  streamingIncidentId,
  livePhase,
  liveEvidence,
  onChatSubmit,
  pendingPrompt,
  onConsumePendingPrompt,
}: AiInvestigationViewProps) {
  const [subMode, setSubMode] = useState<'autonomous' | 'chat'>('autonomous');
  const [expandedSteps, setExpandedSteps] = useState<Record<string, boolean>>({});

  // Chat state
  const [chatInput, setChatInput] = useState('');
  const [chatLoading, setChatLoading] = useState(false);
  const [chatError, setChatError] = useState<string | null>(null);
  const [messages, setMessages] = useState<
    {
      id: string;
      role: 'user' | 'assistant';
      content: string;
      toolTrace?: {
        toolServer: string;
        toolName: string;
        args: Record<string, unknown>;
        result: Record<string, unknown>;
      }[];
    }[]
  >([]);

  const selectedIncident = useMemo(
    () =>
      workspace.incidents.find((i) => i.id === selectedIncidentId) ||
      workspace.incidents[0] ||
      null,
    [workspace.incidents, selectedIncidentId]
  );

  const incidentSessions = useMemo(() => {
    if (!selectedIncident) return [];
    return workspace.sessions.filter((s) => s.incidentId === selectedIncident.id);
  }, [workspace.sessions, selectedIncident]);

  const latestSession = incidentSessions[0] || null;

  const sessionEvidence = useMemo(() => {
    if (streamingIncidentId === selectedIncident?.id && liveEvidence.length > 0) {
      return liveEvidence;
    }
    if (!latestSession) return [];
    return workspace.evidence
      .filter((e) => e.sessionId === latestSession.id)
      .sort((a, b) => a.stepNumber - b.stepNumber);
  }, [
    streamingIncidentId,
    selectedIncident?.id,
    liveEvidence,
    latestSession,
    workspace.evidence,
  ]);

  const handleSendChat = async (e?: React.FormEvent, preset?: string) => {
    e?.preventDefault();
    const text = (preset ?? chatInput).trim();
    if (!text || chatLoading) return;
    setChatError(null);
    if (!preset) setChatInput('');

    const userMsg = { id: `u-${Date.now()}`, role: 'user' as const, content: text };
    const nextHistory = messages.map((m) => ({ role: m.role, content: m.content }));
    setMessages((prev) => [...prev, userMsg]);
    setChatLoading(true);

    try {
      const res = await onChatSubmit(
        text,
        nextHistory,
        selectedIncident?.id,
        selectedIncident?.isSample ?? false
      );
      setMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: 'assistant',
          content: res.reply,
          toolTrace: res.toolTrace,
        },
      ]);
    } catch (err) {
      setChatError(err instanceof Error ? err.message : 'AI Chat request failed.');
    } finally {
      setChatLoading(false);
    }
  };

  useEffect(() => {
    if (pendingPrompt && pendingPrompt.trim()) {
      setSubMode('chat');
      const promptText = pendingPrompt.trim();
      onConsumePendingPrompt?.();
      void handleSendChat(undefined, promptText);
    }
  }, [pendingPrompt]);

  return (
    <div className="space-y-5">
      {/* Mode Switch Toolbar */}
      <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800/90 border border-slate-200 dark:border-slate-700 rounded-lg">
          <button
            type="button"
            onClick={() => setSubMode('autonomous')}
            className={`px-3.5 py-1.5 text-xs font-semibold rounded-md transition-colors inline-flex items-center gap-2 ${
              subMode === 'autonomous'
                ? 'bg-white dark:bg-slate-950 text-blue-700 dark:text-sky-400 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            <Terminal className="w-3.5 h-3.5" />
            <span>Autonomous Incident Agent</span>
          </button>
          <button
            type="button"
            onClick={() => setSubMode('chat')}
            className={`px-3.5 py-1.5 text-xs font-semibold rounded-md transition-colors inline-flex items-center gap-2 ${
              subMode === 'chat'
                ? 'bg-white dark:bg-slate-950 text-blue-700 dark:text-sky-400 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            <MessageSquare className="w-3.5 h-3.5" />
            <span>AI Investigation Chat</span>
          </button>
        </div>

        <div className="text-xs text-slate-600 dark:text-slate-400">
          {workspace.providers.geminiConfigured
            ? 'LLM Reasoning Engine Ready (Server-Side)'
            : 'GEMINI_API_KEY not configured in Settings > Secrets'}
        </div>
      </div>

      {subMode === 'autonomous' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
          {/* Incident Picker */}
          <div className="lg:col-span-4 bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="px-4 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Select Incident
              </h2>
              <span className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
                {workspace.incidents.length}
              </span>
            </div>
            <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-[640px] overflow-y-auto">
              {workspace.incidents.length === 0 ? (
                <div className="p-6 text-center text-xs text-slate-500 dark:text-slate-400">
                  No incidents found. Create a Security Alert or load Sample Data on the Overview.
                </div>
              ) : (
                workspace.incidents.map((inc) => (
                  <button
                    key={inc.id}
                    type="button"
                    onClick={() => onSelectIncident(inc.id)}
                    className={`w-full text-left p-4 transition-colors block ${
                      selectedIncident?.id === inc.id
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
                    <p className="text-xs font-medium text-slate-900 dark:text-slate-100 line-clamp-2 mb-1.5">
                      {inc.title}
                    </p>
                    <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                      <StatusIndicator status={inc.status} />
                      <span>{inc.isSample ? 'Sample' : 'Live'}</span>
                    </div>
                  </button>
                ))
              )}
            </div>
          </div>

          {/* Investigation Workspace */}
          <div className="lg:col-span-8 space-y-5">
            {selectedIncident ? (
              <>
                <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-4">
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div className="space-y-1 flex-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
                        <span className="font-mono font-medium text-blue-700 dark:text-sky-400">
                          {selectedIncident.incidentCode}
                        </span>
                        <span aria-hidden="true">·</span>
                        <SeverityIndicator severity={selectedIncident.severity} />
                        <span aria-hidden="true">·</span>
                        <StatusIndicator status={selectedIncident.status} />
                        {selectedIncident.isSample && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-amber-700 dark:text-amber-400 font-medium">
                              Sample Incident
                            </span>
                          </>
                        )}
                      </div>
                      <h1 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                        {selectedIncident.title}
                      </h1>
                    </div>

                    <button
                      type="button"
                      disabled={streamingIncidentId !== null}
                      onClick={() =>
                        onRunInvestigation(selectedIncident.id, selectedIncident.isSample)
                      }
                      className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap shrink-0"
                    >
                      {streamingIncidentId === selectedIncident.id ? (
                        <>
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          <span>Investigating...</span>
                        </>
                      ) : (
                        <>
                          <Play className="w-3.5 h-3.5" />
                          <span>Run Autonomous Investigation</span>
                        </>
                      )}
                    </button>
                  </div>

                  <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                    {selectedIncident.description}
                  </p>

                  {streamingIncidentId === selectedIncident.id && (
                    <div className="flex items-center gap-2.5 p-3 bg-blue-50 dark:bg-sky-950/50 border border-blue-200 dark:border-sky-800 rounded-lg text-xs text-blue-800 dark:text-sky-300">
                      <Loader2 className="w-3.5 h-3.5 animate-spin text-blue-600 dark:text-sky-400 shrink-0" />
                      <span>{livePhase || 'LLM agent executing tool loop...'}</span>
                    </div>
                  )}

                  {latestSession && (
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-3 border-t border-slate-200 dark:border-slate-800 text-xs">
                      <div>
                        <div className="text-slate-500 dark:text-slate-400">Latest Session</div>
                        <div className="font-mono text-slate-900 dark:text-slate-100">
                          {latestSession.sessionCode}
                        </div>
                      </div>
                      <div>
                        <div className="text-slate-500 dark:text-slate-400">Risk Score</div>
                        <div className="font-mono tabular-nums font-semibold text-amber-700 dark:text-amber-400">
                          {latestSession.riskScore}/100
                        </div>
                      </div>
                      <div>
                        <div className="text-slate-500 dark:text-slate-400">Confidence</div>
                        <div className="font-mono tabular-nums font-semibold text-blue-700 dark:text-sky-400">
                          {latestSession.confidenceScore}%
                        </div>
                      </div>
                      <div>
                        <div className="text-slate-500 dark:text-slate-400">Status</div>
                        <div className="text-slate-900 dark:text-slate-100 capitalize">
                          {latestSession.status}
                        </div>
                      </div>
                    </div>
                  )}

                  {latestSession?.errorMessage && (
                    <div className="p-3 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-lg text-xs text-red-800 dark:text-red-300">
                      {latestSession.errorMessage}
                    </div>
                  )}
                </div>

                {/* Evidence & Dynamic Tool Trace */}
                <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-5 space-y-4">
                  <div className="flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Dynamic AI Tool Execution & Evidence Trail
                    </h2>
                    <span className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
                      {sessionEvidence.length} steps
                    </span>
                  </div>

                  {sessionEvidence.length === 0 ? (
                    <div className="py-10 text-center text-xs text-slate-600 dark:text-slate-400">
                      Click{' '}
                      <span className="text-slate-900 dark:text-slate-100 font-medium">
                        Run Autonomous Investigation
                      </span>{' '}
                      to let the AI agent extract indicators, select threat intelligence & log tools dynamically, map MITRE ATT&CK, and stage human-gated containment actions.
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {sessionEvidence.map((ev) => {
                        const key = `${ev.sessionId}-${ev.stepNumber}`;
                        const isOpen = !!expandedSteps[key];
                        return (
                          <div
                            key={key}
                            className="bg-slate-50 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 space-y-2"
                          >
                            <div className="flex items-center justify-between gap-2 text-xs">
                              <div className="flex items-center gap-2">
                                <span className="font-mono text-slate-600 dark:text-slate-400">
                                  Step {String(ev.stepNumber).padStart(2, '0')}
                                </span>
                                <span aria-hidden="true" className="text-slate-400 dark:text-slate-600">
                                  ·
                                </span>
                                {ev.toolName ? (
                                  <span className="font-mono font-medium text-blue-700 dark:text-sky-400">
                                    {ev.toolServer} / {ev.toolName}
                                  </span>
                                ) : (
                                  <span className="text-emerald-700 dark:text-emerald-400 font-medium">
                                    Agent Conclusion
                                  </span>
                                )}
                              </div>
                              <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                                {new Date(ev.createdAt).toISOString().slice(11, 19)} UTC
                              </span>
                            </div>

                            {ev.reasoning && (
                              <p className="text-xs text-slate-800 dark:text-slate-200 leading-relaxed whitespace-pre-line">
                                {ev.reasoning}
                              </p>
                            )}

                            {(ev.toolArgs !== null || ev.toolResult !== null) && (
                              <div>
                                <button
                                  type="button"
                                  onClick={() =>
                                    setExpandedSteps((prev) => ({
                                      ...prev,
                                      [key]: !prev[key],
                                    }))
                                  }
                                  className="inline-flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 font-medium"
                                >
                                  {isOpen ? (
                                    <ChevronDown className="w-3.5 h-3.5" />
                                  ) : (
                                    <ChevronRight className="w-3.5 h-3.5" />
                                  )}
                                  <span>{isOpen ? 'Hide Payload' : 'Inspect Tool Evidence'}</span>
                                </button>
                                {isOpen && (
                                  <div className="mt-2 space-y-2">
                                    {ev.toolArgs && (
                                      <pre className="p-2.5 bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded text-[11px] font-mono text-slate-800 dark:text-slate-200 overflow-x-auto max-h-40">
                                        {JSON.stringify(ev.toolArgs, null, 2)}
                                      </pre>
                                    )}
                                    {ev.toolResult !== undefined && ev.toolResult !== null && (
                                      <pre className="p-2.5 bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded text-[11px] font-mono text-slate-800 dark:text-slate-200 overflow-x-auto max-h-56">
                                        {JSON.stringify(ev.toolResult, null, 2)}
                                      </pre>
                                    )}
                                  </div>
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </>
            ) : (
              <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl p-10 text-center text-xs text-slate-600 dark:text-slate-400">
                Select or create an incident first.
              </div>
            )}
          </div>
        </div>
      ) : (
        /* Interactive AI Investigation Chat */
        <div className="bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-slate-800 rounded-xl overflow-hidden flex flex-col h-[680px]">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                ThreatLens AI Analyst Chat
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Ask questions to trigger live MCP tools across Threat Intel, SIEM Logs, MITRE ATT&CK, and Report Generation.
              </p>
            </div>
            {selectedIncident && (
              <span className="text-xs font-mono font-medium text-blue-700 dark:text-sky-400">
                Context: {selectedIncident.incidentCode}
              </span>
            )}
          </div>

          {/* Example Prompts */}
          <div className="px-5 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 flex flex-wrap items-center gap-2">
            <span className="text-[11px] text-slate-600 dark:text-slate-400">Examples:</span>
            {EXAMPLE_QUESTIONS.map((q) => (
              <button
                key={q}
                type="button"
                onClick={() => handleSendChat(undefined, q)}
                disabled={chatLoading}
                className="px-2.5 py-1 text-[11px] text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 rounded border border-slate-300 dark:border-slate-700 transition-colors"
              >
                {q}
              </button>
            ))}
          </div>

          {/* Messages */}
          <div className="flex-1 overflow-y-auto p-5 space-y-4">
            {messages.length === 0 ? (
              <div className="py-16 text-center text-xs text-slate-600 dark:text-slate-400 space-y-2">
                <MessageSquare className="w-7 h-7 text-slate-400 dark:text-slate-500 mx-auto" />
                <p>
                  Ask ThreatLens AI to investigate an IP, analyze logs, map MITRE techniques, or generate a report.
                </p>
              </div>
            ) : (
              messages.map((m) => (
                <div
                  key={m.id}
                  className={`p-4 rounded-xl border text-xs space-y-2.5 ${
                    m.role === 'user'
                      ? 'bg-blue-50/80 dark:bg-sky-500/15 border-blue-200 dark:border-sky-500/30 ml-8'
                      : 'bg-slate-50 dark:bg-slate-900/70 border-slate-200 dark:border-slate-800 mr-8'
                  }`}
                >
                  <div className="font-semibold text-slate-800 dark:text-slate-200">
                    {m.role === 'user' ? 'SOC Analyst' : 'ThreatLens AI'}
                  </div>

                  {m.toolTrace && m.toolTrace.length > 0 && (
                    <div className="space-y-1.5 border-b border-slate-200 dark:border-slate-800 pb-2.5">
                      <div className="text-[11px] text-blue-700 dark:text-sky-400 font-medium">
                        Executed {m.toolTrace.length} Tool Call(s):
                      </div>
                      {m.toolTrace.map((t, idx) => (
                        <div
                          key={idx}
                          className="text-[11px] font-mono text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-950 px-2.5 py-1.5 rounded border border-slate-200 dark:border-slate-800"
                        >
                          {t.toolServer} / {t.toolName}({JSON.stringify(t.args)})
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="text-sm text-slate-800 dark:text-slate-200 leading-relaxed whitespace-pre-line">
                    {m.content}
                  </div>
                </div>
              ))
            )}
            {chatLoading && (
              <div className="flex items-center gap-2 text-xs text-blue-700 dark:text-sky-400">
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>Executing investigation tools and reasoning...</span>
              </div>
            )}
            {chatError && (
              <div className="p-3 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-lg text-xs text-red-800 dark:text-red-300">
                {chatError}
              </div>
            )}
          </div>

          <form
            onSubmit={(e) => handleSendChat(e)}
            className="p-4 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 flex items-center gap-3"
          >
            <input
              type="text"
              value={chatInput}
              onChange={(e) => setChatInput(e.target.value)}
              placeholder="Ask ThreatLens AI (e.g., Investigate IP address 8.8.8.8)..."
              className="flex-1 px-3.5 py-2 text-xs bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-blue-600"
            />
            <button
              type="submit"
              disabled={chatLoading || !chatInput.trim()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded-lg transition-colors"
            >
              <Send className="w-3.5 h-3.5" />
              <span>Send</span>
            </button>
          </form>
        </div>
      )}
    </div>
  );
}
