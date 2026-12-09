import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Bell,
  BookOpen,
  Bot,
  FileBarChart2,
  FileSearch,
  FolderKanban,
  GitMerge,
  Globe,
  KeyRound,
  LayoutDashboard,
  Loader2,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Plug,
  Search,
  ShieldCheck,
  Sun,
  Users,
  X,
} from 'lucide-react';
import { AiInvestigationView } from './components/AiInvestigationView';
import { ApprovalCenterView } from './components/ApprovalCenterView';
import { DashboardView } from './components/DashboardView';
import { EventCorrelationView } from './components/EventCorrelationView';
import { IncidentManagementView } from './components/IncidentManagementView';
import { InvestigationReportsView } from './components/InvestigationReportsView';
import { LogAnalysisView } from './components/LogAnalysisView';
import { McpIntegrationsView } from './components/McpIntegrationsView';
import { MitreAttackView } from './components/MitreAttackView';
import { SecurityAlertsView } from './components/SecurityAlertsView';
import { SettingsView } from './components/SettingsView';
import { ThreatIntelligenceView } from './components/ThreatIntelligenceView';
import { UserManagementView } from './components/UserManagementView';
import { useTheme } from './hooks/useTheme';
import {
  AuthUser,
  IncidentStatus,
  InvestigationEvidenceRecord,
  McpToolConfig,
  Severity,
  UserRole,
  WorkspaceBootstrapResponse,
} from './types/threatlens';

export type NavPage =
  | 'dashboard'
  | 'investigation'
  | 'alerts'
  | 'intel'
  | 'logs'
  | 'correlation'
  | 'mitre'
  | 'incidents'
  | 'approvals'
  | 'reports'
  | 'mcp'
  | 'settings'
  | 'users';

const PAGE_LABELS: Record<NavPage, string> = {
  dashboard: 'Overview',
  investigation: 'AI Investigation',
  alerts: 'Security Alerts',
  intel: 'Threat Intelligence',
  logs: 'Log Analysis',
  correlation: 'Event Correlation',
  mitre: 'MITRE ATT&CK',
  incidents: 'Incidents',
  approvals: 'Approval Center',
  reports: 'Reports',
  mcp: 'MCP Integrations',
  settings: 'Settings',
  users: 'User Management',
};

function ThreatLensMark() {
  return (
    <svg
      viewBox="0 0 28 28"
      className="w-6 h-6 shrink-0"
      fill="none"
      aria-hidden="true"
    >
      <circle cx="14" cy="14" r="12" className="stroke-blue-600/20 dark:stroke-sky-400/25" strokeWidth="1.5" strokeDasharray="2 2.5" />
      <path
        d="M14 5.5L20.5 8.2V13.4C20.5 17.5 17.7 21.1 14 22.5C10.3 21.1 7.5 17.5 7.5 13.4V8.2L14 5.5Z"
        className="fill-blue-600 dark:fill-sky-500"
      />
      <circle cx="14" cy="13.5" r="2.2" className="fill-white dark:fill-slate-950" />
    </svg>
  );
}

export default function App() {
  const { isDark, setTheme } = useTheme();
  const [workspace, setWorkspace] = useState<WorkspaceBootstrapResponse | null>(null);
  const [loadingWorkspace, setLoadingWorkspace] = useState(true);
  const [globalError, setGlobalError] = useState<string | null>(null);

  const [activePage, setActivePage] = useState<NavPage>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [selectedIncidentId, setSelectedIncidentId] = useState<number | null>(null);

  // Command / quick search state
  const [commandQuery, setCommandQuery] = useState('');
  const [commandOpen, setCommandOpen] = useState(false);
  const [pendingChatPrompt, setPendingChatPrompt] = useState<string | null>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);

  // Live SSE streaming state
  const [streamingIncidentId, setStreamingIncidentId] = useState<number | null>(null);
  const [livePhase, setLivePhase] = useState('');
  const [liveEvidence, setLiveEvidence] = useState<InvestigationEvidenceRecord[]>([]);

  const apiRequest = useCallback(
    async <T,>(url: string, init: RequestInit = {}): Promise<T> => {
      const headers = new Headers(init.headers || {});
      if (init.body && !headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json');
      }
      const res = await fetch(url, { ...init, headers });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(
          (data as { error?: string }).error || `Request failed (${res.status})`
        );
      }
      return data as T;
    },
    []
  );

  const loadWorkspace = useCallback(async () => {
    setLoadingWorkspace(true);
    setGlobalError(null);
    try {
      const data = await apiRequest<WorkspaceBootstrapResponse>('/api/bootstrap');
      setWorkspace(data);
      setSelectedIncidentId((prev) =>
        prev && data.incidents.some((i) => i.id === prev)
          ? prev
          : data.incidents[0]?.id ?? null
      );
    } catch (err) {
      setGlobalError(
        err instanceof Error ? err.message : 'Failed to load ThreatLens AI workspace.'
      );
    } finally {
      setLoadingWorkspace(false);
    }
  }, [apiRequest]);

  useEffect(() => {
    void loadWorkspace();
  }, [loadWorkspace]);

  // Keyboard shortcut: '/' or Cmd/Ctrl+K focuses command bar
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const inInput =
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable);
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
        setCommandOpen(true);
      } else if (e.key === '/' && !inInput) {
        e.preventDefault();
        searchInputRef.current?.focus();
        setCommandOpen(true);
      } else if (e.key === 'Escape') {
        setCommandOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  // Workspace mutation handlers
  const handleLoadSample = async () => {
    const res = await apiRequest<{ workspace: WorkspaceBootstrapResponse }>(
      '/api/sample/load',
      { method: 'POST' }
    );
    setWorkspace(res.workspace);
    setSelectedIncidentId(res.workspace.incidents[0]?.id ?? null);
  };

  const handleClearSample = async () => {
    const res = await apiRequest<{ workspace: WorkspaceBootstrapResponse }>(
      '/api/sample/clear',
      { method: 'POST' }
    );
    setWorkspace(res.workspace);
    setSelectedIncidentId(res.workspace.incidents[0]?.id ?? null);
  };

  const handleCreateAlert = async (payload: {
    title: string;
    description: string;
    severity: Severity;
    source: string;
    sourceIp: string;
    targetHost: string;
    affectedUser: string;
    rawPayload: string;
  }) => {
    const res = await apiRequest<{
      incident: { id: number };
      workspace: WorkspaceBootstrapResponse;
    }>('/api/alerts', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setWorkspace(res.workspace);
    setSelectedIncidentId(res.incident.id);
  };

  const handleRunInvestigation = async (incidentId: number, sampleMode: boolean) => {
    setStreamingIncidentId(incidentId);
    setLivePhase('Initializing autonomous AI investigation session...');
    setLiveEvidence([]);
    setGlobalError(null);

    try {
      const response = await fetch(`/api/investigate/${incidentId}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ sampleMode }),
      });

      if (!response.ok || !response.body) {
        const errBody = await response.json().catch(() => ({}));
        throw new Error(
          (errBody as { error?: string }).error ||
            `Investigation failed (${response.status})`
        );
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });

        const chunks = buffer.split('\n\n');
        buffer = chunks.pop() || '';

        for (const chunk of chunks) {
          const line = chunk
            .split('\n')
            .find((l) => l.startsWith('data: '));
          if (!line) continue;
          try {
            const evt = JSON.parse(line.slice(6)) as {
              type: string;
              message?: string;
              evidence?: InvestigationEvidenceRecord;
              workspace?: WorkspaceBootstrapResponse;
            };
            if (evt.type === 'phase' && evt.message) {
              setLivePhase(evt.message);
            } else if (evt.type === 'evidence' && evt.evidence) {
              const ev = evt.evidence;
              setLiveEvidence((prev) => [...prev, ev]);
            } else if (evt.type === 'workspace' && evt.workspace) {
              setWorkspace(evt.workspace);
            } else if (evt.type === 'error' && evt.message) {
              setGlobalError(evt.message);
            }
          } catch {
            // Skip malformed SSE line
          }
        }
      }
    } catch (err) {
      setGlobalError(
        err instanceof Error ? err.message : 'Autonomous investigation failed.'
      );
    } finally {
      setStreamingIncidentId(null);
      setLivePhase('');
    }
  };

  const handleChatSubmit = async (
    message: string,
    history: { role: 'user' | 'assistant'; content: string }[],
    incidentId?: number,
    sampleMode?: boolean
  ) => {
    const res = await apiRequest<{
      reply: string;
      toolTrace: {
        toolServer: string;
        toolName: string;
        args: Record<string, unknown>;
        result: Record<string, unknown>;
      }[];
      workspace: WorkspaceBootstrapResponse;
    }>('/api/chat', {
      method: 'POST',
      body: JSON.stringify({ message, history, incidentId, sampleMode }),
    });
    if (res.workspace) {
      setWorkspace(res.workspace);
    }
    return { reply: res.reply, toolTrace: res.toolTrace };
  };

  const handleLookupIntel = async (payload: {
    indicator: string;
    indicatorType?: string;
    incidentId?: number;
    sampleMode: boolean;
  }) => {
    const res = await apiRequest<{ workspace: WorkspaceBootstrapResponse }>(
      '/api/intel/lookup',
      { method: 'POST', body: JSON.stringify(payload) }
    );
    setWorkspace(res.workspace);
  };

  const handleUploadLogs = async (payload: {
    filename: string;
    content: string;
    sourceHint?: string;
    incidentId?: number;
  }) => {
    const res = await apiRequest<{
      insertedCount: number;
      detections: {
        repeatedFailedLogins: { actor: string; failedAttempts: number }[];
        unusualIpActivity: { ip: string; eventCount: number }[];
        suspiciousPatterns: { eventCode: string; finding: string; severity: string }[];
      };
      workspace: WorkspaceBootstrapResponse;
    }>('/api/logs/upload', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setWorkspace(res.workspace);
    return { insertedCount: res.insertedCount, detections: res.detections };
  };

  const handleCorrelateEvents = async (payload: {
    eventIds: number[];
    title: string;
  }) => {
    const res = await apiRequest<{
      incident: { id: number };
      workspace: WorkspaceBootstrapResponse;
    }>('/api/logs/correlate', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setWorkspace(res.workspace);
    setSelectedIncidentId(res.incident.id);
  };

  const handleUpdateIncident = async (
    incidentId: number,
    patch: { status?: IncidentStatus; assignedAnalyst?: string; newNote?: string }
  ) => {
    const res = await apiRequest<{ workspace: WorkspaceBootstrapResponse }>(
      `/api/incidents/${incidentId}`,
      { method: 'PATCH', body: JSON.stringify(patch) }
    );
    setWorkspace(res.workspace);
  };

  const handleDecideApproval = async (
    approvalId: number,
    decision: 'Approved' | 'Rejected',
    decisionNote: string
  ) => {
    const res = await apiRequest<{ workspace: WorkspaceBootstrapResponse }>(
      `/api/approvals/${approvalId}/decide`,
      {
        method: 'POST',
        body: JSON.stringify({ decision, decisionNote }),
      }
    );
    setWorkspace(res.workspace);
  };

  const handleGenerateReport = async (incidentId: number) => {
    const res = await apiRequest<{ workspace: WorkspaceBootstrapResponse }>(
      `/api/reports/generate/${incidentId}`,
      { method: 'POST' }
    );
    setWorkspace(res.workspace);
  };

  const handleUpdateMcp = async (
    mcpId: number,
    patch: { enabled?: boolean; tools?: McpToolConfig[] }
  ) => {
    const res = await apiRequest<{ workspace: WorkspaceBootstrapResponse }>(
      `/api/mcp/${mcpId}`,
      { method: 'PATCH', body: JSON.stringify(patch) }
    );
    setWorkspace(res.workspace);
  };

  const handleTestMcp = async (
    toolName: string,
    args: Record<string, unknown>,
    sampleMode: boolean
  ) => {
    const res = await apiRequest<{
      serverName: string;
      result: unknown;
      workspace: WorkspaceBootstrapResponse;
    }>('/api/mcp/test', {
      method: 'POST',
      body: JSON.stringify({ toolName, args, sampleMode }),
    });
    setWorkspace(res.workspace);
    return { serverName: res.serverName, result: res.result };
  };

  const fetchUsers = useCallback(async () => {
    const res = await apiRequest<{ users: AuthUser[] }>('/api/users');
    return res.users;
  }, [apiRequest]);

  const handleUpdateUser = async (
    userId: number,
    patch: { role?: UserRole; isActive?: boolean }
  ) => {
    const res = await apiRequest<{ users: AuthUser[] }>(`/api/users/${userId}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    });
    return res.users;
  };

  const quickMatches = useMemo(() => {
    if (!workspace) return { incidents: [], pages: [] as { id: NavPage; label: string }[] };
    const q = commandQuery.trim().toLowerCase();
    const pages = (Object.keys(PAGE_LABELS) as NavPage[])
      .map((id) => ({ id, label: PAGE_LABELS[id] }))
      .filter((p) => !q || p.label.toLowerCase().includes(q));
    const incidents = q
      ? workspace.incidents
          .filter(
            (i) =>
              i.incidentCode.toLowerCase().includes(q) ||
              i.title.toLowerCase().includes(q) ||
              i.source.toLowerCase().includes(q)
          )
          .slice(0, 5)
      : workspace.incidents.slice(0, 4);
    return { incidents, pages: pages.slice(0, 5) };
  }, [workspace, commandQuery]);

  const handleAskFromTopBar = () => {
    const q = commandQuery.trim();
    if (q) {
      setPendingChatPrompt(q);
      setCommandQuery('');
    }
    setCommandOpen(false);
    setActivePage('investigation');
  };

  if (!workspace && loadingWorkspace) {
    return (
      <div className="min-h-screen bg-[#f6f8fb] dark:bg-[#090e1a] text-slate-700 dark:text-slate-300 flex items-center justify-center gap-2.5 text-sm">
        <Loader2 className="w-4 h-4 animate-spin text-blue-600 dark:text-sky-400" />
        <span>Loading ThreatLens AI workspace...</span>
      </div>
    );
  }

  if (!workspace) {
    return (
      <div className="min-h-screen bg-[#f6f8fb] dark:bg-[#090e1a] text-slate-800 dark:text-slate-200 flex flex-col items-center justify-center p-6 gap-4 text-center">
        <div className="text-sm text-red-700 dark:text-red-400 max-w-md">
          {globalError || 'Unable to connect to ThreatLens AI workspace.'}
        </div>
        <button
          type="button"
          onClick={loadWorkspace}
          className="px-4 py-2 text-xs font-semibold bg-blue-600 hover:bg-blue-700 text-white rounded-lg"
        >
          Retry Connection
        </button>
      </div>
    );
  }

  const pendingApprovalsCount = workspace.approvals.filter(
    (a) => a.status === 'Pending'
  ).length;

  const navItems: {
    id: NavPage;
    label: string;
    icon: typeof LayoutDashboard;
    count?: number;
    highlight?: boolean;
  }[] = [
    { id: 'dashboard', label: 'Overview', icon: LayoutDashboard },
    { id: 'investigation', label: 'AI Investigation', icon: Bot },
    { id: 'alerts', label: 'Security Alerts', icon: Bell, count: workspace.alerts.length },
    { id: 'incidents', label: 'Incidents', icon: FolderKanban, count: workspace.incidents.length },
    { id: 'approvals', label: 'Approval Center', icon: ShieldCheck, count: pendingApprovalsCount, highlight: pendingApprovalsCount > 0 },
    { id: 'intel', label: 'Threat Intelligence', icon: Globe },
    { id: 'logs', label: 'Log Analysis', icon: FileSearch },
    { id: 'correlation', label: 'Event Correlation', icon: GitMerge },
    { id: 'mitre', label: 'MITRE ATT&CK', icon: BookOpen },
    { id: 'reports', label: 'Reports', icon: FileBarChart2 },
    { id: 'mcp', label: 'MCP Integrations', icon: Plug },
    { id: 'settings', label: 'Settings', icon: KeyRound },
    { id: 'users', label: 'User Management', icon: Users },
  ];

  const navigateToIncident = (incidentId: number, targetPage: NavPage = 'incidents') => {
    setSelectedIncidentId(incidentId);
    setActivePage(targetPage);
    setMobileMenuOpen(false);
    setCommandOpen(false);
  };

  const initials = (workspace.user.displayName || 'SO')
    .split(/\s+/)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() || '')
    .join('');

  return (
    <div className="min-h-screen bg-[#f6f8fb] dark:bg-[#090e1a] text-slate-900 dark:text-slate-100 flex">
      {/* Mobile Sidebar Overlay */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 bg-slate-950/50 z-40 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* Left Sidebar (Vigil-inspired crisp navigation rail) */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 bg-white dark:bg-[#0f172a] border-r border-slate-200/90 dark:border-slate-800 flex flex-col transition-all duration-200 lg:static lg:translate-x-0 shrink-0 ${
          sidebarCollapsed ? 'lg:w-[68px]' : 'w-60'
        } ${mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'}`}
      >
        <div className="h-14 px-4 border-b border-slate-200/80 dark:border-slate-800 flex items-center justify-between gap-2">
          <button
            type="button"
            onClick={() => setActivePage('dashboard')}
            className="flex items-center gap-2.5 min-w-0 text-left"
          >
            <ThreatLensMark />
            {!sidebarCollapsed && (
              <span className="font-display text-[15px] font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap truncate">
                ThreatLens AI
              </span>
            )}
          </button>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            aria-label="Close sidebar"
            className="lg:hidden p-1 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-2.5 py-3 space-y-0.5">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                title={sidebarCollapsed ? item.label : undefined}
                onClick={() => {
                  setActivePage(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`w-full flex items-center justify-between px-3 py-2 text-[12.5px] rounded-lg transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-blue-50/90 dark:bg-sky-500/15 text-blue-700 dark:text-sky-300 font-semibold border border-blue-200/70 dark:border-sky-500/30'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100/80 dark:hover:bg-slate-800/70 border border-transparent font-medium'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                  {!sidebarCollapsed && <span className="truncate">{item.label}</span>}
                </span>
                {!sidebarCollapsed && typeof item.count === 'number' && item.count > 0 && (
                  <span
                    className={`font-mono tabular-nums text-[11px] ml-2 ${
                      item.highlight
                        ? 'text-red-600 dark:text-red-400 font-semibold'
                        : 'text-slate-400 dark:text-slate-500'
                    }`}
                  >
                    {item.count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Bottom Status & Collapse Rail */}
        <div className="p-3 border-t border-slate-200/80 dark:border-slate-800 space-y-2 text-xs">
          {!sidebarCollapsed && (
            <button
              type="button"
              onClick={() => {
                setActivePage('approvals');
                setMobileMenuOpen(false);
              }}
              className="w-full text-left px-2.5 py-2 rounded-lg bg-slate-50 dark:bg-slate-800/60 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-200/80 dark:border-slate-700/80 transition-colors"
            >
              <div className="flex items-center justify-between text-[11.5px] font-medium text-slate-700 dark:text-slate-200">
                <span>
                  {pendingApprovalsCount > 0
                    ? `${pendingApprovalsCount} decision${pendingApprovalsCount > 1 ? 's' : ''} wait on you`
                    : 'All containment gates clear'}
                </span>
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                {workspace.user.displayName} · {workspace.user.role}
              </div>
            </button>
          )}

          <button
            type="button"
            onClick={() => setSidebarCollapsed((c) => !c)}
            className="hidden lg:flex w-full items-center gap-2 px-2.5 py-1.5 text-[11.5px] font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800/60 transition-colors"
          >
            {sidebarCollapsed ? (
              <PanelLeftOpen className="w-4 h-4 mx-auto" />
            ) : (
              <>
                <PanelLeftClose className="w-3.5 h-3.5 shrink-0" />
                <span>Collapse</span>
              </>
            )}
          </button>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar: Clean 3-Zone Header */}
        <header className="h-14 px-4 md:px-5 bg-white dark:bg-[#0f172a] border-b border-slate-200/90 dark:border-slate-800 flex items-center justify-between gap-4 shrink-0 relative z-30">
          {/* Zone 1: Mobile toggle + Page label */}
          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden p-1.5 text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white rounded-lg bg-slate-50 dark:bg-slate-800 border border-slate-200 dark:border-slate-700"
            >
              <Menu className="w-4 h-4" />
            </button>
            <span className="text-sm font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
              {PAGE_LABELS[activePage]}
            </span>
          </div>

          {/* Zone 2: Center Command & Search Bar */}
          <div className="hidden md:block flex-1 max-w-xl relative">
            <div className="flex items-center bg-slate-50 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-700/80 focus-within:border-blue-500 dark:focus-within:border-sky-500 rounded-xl px-3 py-1 gap-2 transition-colors">
              <Search className="w-3.5 h-3.5 text-slate-400 shrink-0" aria-hidden="true" />
              <input
                ref={searchInputRef}
                type="text"
                value={commandQuery}
                onFocus={() => setCommandOpen(true)}
                onChange={(e) => {
                  setCommandQuery(e.target.value);
                  setCommandOpen(true);
                }}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && commandQuery.trim()) {
                    e.preventDefault();
                    handleAskFromTopBar();
                  }
                }}
                placeholder="Ask ThreatLens, search incidents, or jump to a view..."
                aria-label="Search or ask ThreatLens AI"
                className="flex-1 bg-transparent text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none min-w-0"
              />
              <kbd className="hidden xl:inline-block text-[10px] font-mono text-slate-400 dark:text-slate-500 border border-slate-200 dark:border-slate-700 rounded px-1.5 py-0.5">
                /
              </kbd>
              <button
                type="button"
                onClick={handleAskFromTopBar}
                className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-semibold text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
              >
                <Bot className="w-3 h-3 text-blue-600 dark:text-sky-400" />
                <span>Ask AI</span>
              </button>
            </div>

            {commandOpen && (
              <>
                <div
                  className="fixed inset-0 z-10"
                  onClick={() => setCommandOpen(false)}
                />
                <div className="absolute left-0 right-0 top-full mt-1.5 z-20 bg-white dark:bg-[#0f172a] border border-slate-200 dark:border-slate-700 rounded-xl shadow-lg overflow-hidden divide-y divide-slate-100 dark:divide-slate-800 text-xs">
                  {quickMatches.pages.length > 0 && (
                    <div className="p-2">
                      <div className="px-2 py-1 text-[10.5px] font-semibold text-slate-400 dark:text-slate-500">
                        Jump to View
                      </div>
                      <div className="flex flex-wrap gap-1 mt-1 px-1">
                        {quickMatches.pages.map((p) => (
                          <button
                            key={p.id}
                            type="button"
                            onClick={() => {
                              setActivePage(p.id);
                              setCommandOpen(false);
                              setCommandQuery('');
                            }}
                            className="px-2.5 py-1 rounded-md text-xs text-slate-700 dark:text-slate-300 bg-slate-50 dark:bg-slate-800 hover:bg-blue-50 dark:hover:bg-sky-500/20 hover:text-blue-700 dark:hover:text-sky-300 transition-colors"
                          >
                            {p.label}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  {quickMatches.incidents.length > 0 && (
                    <div className="p-2">
                      <div className="px-2 py-1 text-[10.5px] font-semibold text-slate-400 dark:text-slate-500">
                        Matching Incidents
                      </div>
                      {quickMatches.incidents.map((inc) => (
                        <button
                          key={inc.id}
                          type="button"
                          onClick={() => {
                            navigateToIncident(inc.id, 'incidents');
                            setCommandQuery('');
                          }}
                          className="w-full text-left px-2.5 py-1.5 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800/80 flex items-center justify-between gap-2"
                        >
                          <span className="truncate text-slate-800 dark:text-slate-200">
                            <span className="font-mono font-medium text-blue-700 dark:text-sky-400 mr-2">
                              {inc.incidentCode}
                            </span>
                            {inc.title}
                          </span>
                          <span className="text-[11px] text-slate-500 dark:text-slate-400 shrink-0">
                            {inc.severity}
                          </span>
                        </button>
                      ))}
                    </div>
                  )}

                  {commandQuery.trim() && (
                    <button
                      type="button"
                      onClick={handleAskFromTopBar}
                      className="w-full text-left px-4 py-2.5 bg-blue-50/70 dark:bg-sky-500/10 hover:bg-blue-100/70 dark:hover:bg-sky-500/20 text-blue-700 dark:text-sky-300 font-medium flex items-center gap-2"
                    >
                      <Bot className="w-3.5 h-3.5 shrink-0" />
                      <span className="truncate">
                        Ask ThreatLens AI: &ldquo;{commandQuery.trim()}&rdquo;
                      </span>
                    </button>
                  )}
                </div>
              </>
            )}
          </div>

          {/* Zone 3: Autonomy Status + Light/Dark Theme Switcher + Primary Action */}
          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setActivePage('approvals')}
              title="Review human-gated containment approvals"
              className="hidden xl:inline-flex items-center gap-1.5 px-3 py-1.5 text-[11.5px] font-medium text-slate-700 dark:text-slate-300 bg-slate-50 dark:bg-slate-800/80 hover:bg-slate-100 dark:hover:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <span className="text-slate-500 dark:text-slate-400">Autonomy</span>
              <span className="font-semibold text-slate-900 dark:text-slate-100">
                Assist · {pendingApprovalsCount} gated
              </span>
            </button>

            {/* Light / Dark Mode Switcher */}
            <div
              role="group"
              aria-label="Theme mode"
              className="inline-flex items-center p-0.5 bg-slate-100 dark:bg-slate-800/90 border border-slate-200 dark:border-slate-700 rounded-lg shrink-0"
            >
              <button
                type="button"
                onClick={() => setTheme('light')}
                aria-pressed={!isDark}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-[11.5px] font-medium rounded-md transition-colors whitespace-nowrap ${
                  !isDark
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Sun className="w-3.5 h-3.5 text-amber-500" aria-hidden="true" />
                <span>Light</span>
              </button>
              <button
                type="button"
                onClick={() => setTheme('dark')}
                aria-pressed={isDark}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-[11.5px] font-medium rounded-md transition-colors whitespace-nowrap ${
                  isDark
                    ? 'bg-slate-950 text-slate-100 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <Moon className="w-3.5 h-3.5 text-sky-400" aria-hidden="true" />
                <span>Dark</span>
              </button>
            </div>

            <button
              type="button"
              disabled={streamingIncidentId !== null}
              onClick={() => {
                setGlobalError(null);
                if (activePage === 'investigation') {
                  const targetIncident =
                    workspace.incidents.find((i) => i.id === selectedIncidentId) ||
                    workspace.incidents[0];
                  if (targetIncident) {
                    void handleRunInvestigation(targetIncident.id, targetIncident.isSample);
                  } else {
                    setActivePage('alerts');
                  }
                } else {
                  setActivePage('investigation');
                }
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              {streamingIncidentId !== null ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Activity className="w-3.5 h-3.5" />
              )}
              <span>
                {streamingIncidentId !== null
                  ? 'Investigating...'
                  : activePage === 'investigation'
                  ? 'Run Investigation'
                  : 'Investigate'}
              </span>
            </button>

            <div
              title={`${workspace.user.displayName} (${workspace.user.role})`}
              className="hidden sm:flex w-7 h-7 rounded-full bg-blue-50 dark:bg-sky-500/20 border border-blue-200 dark:border-sky-500/30 text-[11px] font-semibold text-blue-700 dark:text-sky-300 items-center justify-center shrink-0"
            >
              {initials}
            </div>
          </div>
        </header>

        {/* Page Body */}
        <main className="flex-1 p-4 md:p-6 overflow-y-auto">
          <div className="max-w-[1440px] mx-auto space-y-5">
            {globalError && (
              <div className="p-3.5 bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-900 rounded-xl text-xs text-red-800 dark:text-red-300 flex items-center justify-between gap-3">
                <span>{globalError}</span>
                <button
                  type="button"
                  onClick={() => setGlobalError(null)}
                  className="text-red-700 dark:text-red-300 hover:underline font-medium"
                >
                  Dismiss
                </button>
              </div>
            )}

            {activePage === 'dashboard' && (
              <DashboardView
                workspace={workspace}
                isDark={isDark}
                onRefresh={loadWorkspace}
                onLoadSample={handleLoadSample}
                onClearSample={handleClearSample}
                onNavigateIncident={(id) => navigateToIncident(id, 'incidents')}
                onInvestigateIncident={(id) => navigateToIncident(id, 'investigation')}
                onNavigatePage={(p) => setActivePage(p as NavPage)}
              />
            )}

            {activePage === 'investigation' && (
              <AiInvestigationView
                workspace={workspace}
                selectedIncidentId={selectedIncidentId}
                onSelectIncident={setSelectedIncidentId}
                onRunInvestigation={handleRunInvestigation}
                streamingIncidentId={streamingIncidentId}
                livePhase={livePhase}
                liveEvidence={liveEvidence}
                onChatSubmit={handleChatSubmit}
                pendingPrompt={pendingChatPrompt}
                onConsumePendingPrompt={() => setPendingChatPrompt(null)}
              />
            )}

            {activePage === 'alerts' && (
              <SecurityAlertsView
                workspace={workspace}
                onCreateAlert={handleCreateAlert}
                onInvestigateAlertIncident={(alertId) => {
                  const inc = workspace.incidents.find((i) => i.alertId === alertId);
                  if (inc) {
                    navigateToIncident(inc.id, 'investigation');
                  } else {
                    setActivePage('investigation');
                  }
                }}
              />
            )}

            {activePage === 'intel' && (
              <ThreatIntelligenceView
                workspace={workspace}
                onLookupIntel={handleLookupIntel}
              />
            )}

            {activePage === 'logs' && (
              <LogAnalysisView
                workspace={workspace}
                onUploadLogs={handleUploadLogs}
                onNavigateCorrelation={() => setActivePage('correlation')}
              />
            )}

            {activePage === 'correlation' && (
              <EventCorrelationView
                workspace={workspace}
                onCorrelateEvents={handleCorrelateEvents}
              />
            )}

            {activePage === 'mitre' && (
              <MitreAttackView
                workspace={workspace}
                onNavigateIncident={(id) => navigateToIncident(id, 'incidents')}
              />
            )}

            {activePage === 'incidents' && (
              <IncidentManagementView
                workspace={workspace}
                selectedIncidentId={selectedIncidentId}
                onSelectIncident={setSelectedIncidentId}
                onUpdateIncident={handleUpdateIncident}
                onLaunchInvestigation={(id) => navigateToIncident(id, 'investigation')}
                onGenerateReport={handleGenerateReport}
              />
            )}

            {activePage === 'approvals' && (
              <ApprovalCenterView
                workspace={workspace}
                onDecideApproval={handleDecideApproval}
                onNavigateIncident={(id) => navigateToIncident(id, 'incidents')}
              />
            )}

            {activePage === 'reports' && (
              <InvestigationReportsView
                workspace={workspace}
                onGenerateReport={handleGenerateReport}
              />
            )}

            {activePage === 'mcp' && (
              <McpIntegrationsView
                workspace={workspace}
                onUpdateMcp={handleUpdateMcp}
                onTestMcp={handleTestMcp}
              />
            )}

            {activePage === 'settings' && (
              <SettingsView
                workspace={workspace}
                onLoadSample={handleLoadSample}
                onClearSample={handleClearSample}
              />
            )}

            {activePage === 'users' && (
              <UserManagementView
                workspace={workspace}
                fetchUsers={fetchUsers}
                onUpdateUser={handleUpdateUser}
              />
            )}
          </div>
        </main>
      </div>
    </div>
  );
}
