import { useCallback, useEffect, useRef, useState } from 'react';
import { onAuthStateChanged, signInWithPopup, signOut, User } from 'firebase/auth';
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
  LogOut,
  Menu,
  Plug,
  Shield,
  ShieldCheck,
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
import { LoginView } from './components/LoginView';
import { McpIntegrationsView } from './components/McpIntegrationsView';
import { MitreAttackView } from './components/MitreAttackView';
import { SecurityAlertsView } from './components/SecurityAlertsView';
import { SettingsView } from './components/SettingsView';
import { ThreatIntelligenceView } from './components/ThreatIntelligenceView';
import { UserManagementView } from './components/UserManagementView';
import { auth, googleAuthProvider } from './lib/firebase';
import {
  AuthUser,
  IncidentStatus,
  InvestigationEvidenceRecord,
  McpToolConfig,
  Severity,
  UserRole,
  WorkspaceBootstrapResponse,
} from './types/threatlens';

type NavPage =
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
  dashboard: 'Dashboard',
  investigation: 'AI Investigation',
  alerts: 'Security Alerts',
  intel: 'Threat Intelligence',
  logs: 'Log Analysis',
  correlation: 'Event Correlation',
  mitre: 'MITRE ATT&CK',
  incidents: 'Incident Management',
  approvals: 'Approval Center',
  reports: 'Investigation Reports',
  mcp: 'MCP Integrations',
  settings: 'Settings',
  users: 'User Management',
};

export default function App() {
  const [firebaseUser, setFirebaseUser] = useState<User | null>(null);
  const [reviewerToken, setReviewerToken] = useState<string | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [workspace, setWorkspace] = useState<WorkspaceBootstrapResponse | null>(null);
  const [loadingWorkspace, setLoadingWorkspace] = useState(false);
  const [globalError, setGlobalError] = useState<string | null>(null);

  const [activePage, setActivePage] = useState<NavPage>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [selectedIncidentId, setSelectedIncidentId] = useState<number | null>(null);

  // Live SSE streaming state
  const [streamingIncidentId, setStreamingIncidentId] = useState<number | null>(null);
  const [livePhase, setLivePhase] = useState('');
  const [liveEvidence, setLiveEvidence] = useState<InvestigationEvidenceRecord[]>([]);

  const currentUserRef = useRef<User | null>(null);
  const reviewerTokenRef = useRef<string | null>(null);

  const getToken = useCallback(async (forceRefresh = false): Promise<string> => {
    if (reviewerTokenRef.current) {
      return reviewerTokenRef.current;
    }
    const u = currentUserRef.current || auth.currentUser;
    if (!u) throw new Error('Authentication required.');
    return u.getIdToken(forceRefresh);
  }, []);

  const apiRequest = useCallback(
    async <T,>(url: string, init: RequestInit = {}): Promise<T> => {
      const execute = async (forceRefresh: boolean) => {
        const token = await getToken(forceRefresh);
        const headers = new Headers(init.headers || {});
        headers.set('Authorization', `Bearer ${token}`);
        if (init.body && !headers.has('Content-Type')) {
          headers.set('Content-Type', 'application/json');
        }
        return fetch(url, { ...init, headers });
      };

      let res = await execute(false);
      if (res.status === 401 && !reviewerTokenRef.current) {
        res = await execute(true);
      }

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (res.status === 401 && reviewerTokenRef.current) {
          reviewerTokenRef.current = null;
          setReviewerToken(null);
          setWorkspace(null);
        }
        throw new Error(
          (data as { error?: string }).error || `Request failed (${res.status})`
        );
      }
      return data as T;
    },
    [getToken]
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
    const unsub = onAuthStateChanged(auth, async (user) => {
      currentUserRef.current = user;
      setFirebaseUser(user);
      setAuthReady(true);
      if (user) {
        reviewerTokenRef.current = null;
        setReviewerToken(null);
        await loadWorkspace();
      } else if (!reviewerTokenRef.current) {
        setWorkspace(null);
      }
    });
    return () => unsub();
  }, [loadWorkspace]);

  const handleGoogleSignIn = async () => {
    setAuthError(null);
    try {
      await signInWithPopup(auth, googleAuthProvider);
    } catch (err) {
      const raw = err instanceof Error ? err.message : 'Google Sign-In failed.';
      if (raw.includes('auth/unauthorized-domain')) {
        const host = window.location.hostname;
        setAuthError(
          `Domain "${host}" is not authorized in Firebase Authentication. Add "${host}" under Firebase Console → Project "continual-fold-bc70r" → Authentication → Settings → Authorized domains, then refresh and sign in again.`
        );
      } else {
        setAuthError(raw);
      }
    }
  };

  const handleReviewerAuth = async (
    endpoint: '/api/auth/reviewer-login' | '/api/auth/reviewer-setup',
    email: string,
    password: string
  ) => {
    setAuthError(null);
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    const data = (await res.json().catch(() => ({}))) as {
      token?: string;
      error?: string;
    };
    if (!res.ok || !data.token) {
      throw new Error(data.error || 'Reviewer authentication failed.');
    }
    reviewerTokenRef.current = data.token;
    setReviewerToken(data.token);
    await loadWorkspace();
  };

  const handleReviewerSignIn = (email: string, password: string) =>
    handleReviewerAuth('/api/auth/reviewer-login', email, password);

  const handleReviewerSetup = (email: string, password: string) =>
    handleReviewerAuth('/api/auth/reviewer-setup', email, password);

  const handleUpdateReviewerConfig = async (payload: {
    email?: string;
    password?: string;
    enabled?: boolean;
  }) => {
    const res = await apiRequest<{
      status: WorkspaceBootstrapResponse['reviewerAccess'];
    }>('/api/auth/reviewer-config', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setWorkspace((prev) =>
      prev ? { ...prev, reviewerAccess: res.status } : prev
    );
  };

  const handleSignOut = async () => {
    reviewerTokenRef.current = null;
    setReviewerToken(null);
    if (firebaseUser) {
      await signOut(auth);
    }
    setAuthError(null);
    setGlobalError(null);
    setWorkspace(null);
    setActivePage('dashboard');
  };

  // Workspace mutation handlers
  const handleLoadDemo = async () => {
    const res = await apiRequest<{ workspace: WorkspaceBootstrapResponse }>(
      '/api/demo/load',
      { method: 'POST' }
    );
    setWorkspace(res.workspace);
    setSelectedIncidentId(res.workspace.incidents[0]?.id ?? null);
  };

  const handleClearDemo = async () => {
    const res = await apiRequest<{ workspace: WorkspaceBootstrapResponse }>(
      '/api/demo/clear',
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

  const handleRunInvestigation = async (incidentId: number, demoMode: boolean) => {
    setStreamingIncidentId(incidentId);
    setLivePhase('Initializing autonomous AI investigation session...');
    setLiveEvidence([]);
    setGlobalError(null);

    try {
      const executeInvestigation = async (forceRefresh: boolean) => {
        const token = await getToken(forceRefresh);
        return fetch(`/api/investigate/${incidentId}`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ demoMode }),
        });
      };

      let response = await executeInvestigation(false);
      if (response.status === 401 && !reviewerTokenRef.current) {
        response = await executeInvestigation(true);
      }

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
    demoMode?: boolean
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
      body: JSON.stringify({ message, history, incidentId, demoMode }),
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
    demoMode: boolean;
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
    demoMode: boolean
  ) => {
    const res = await apiRequest<{
      serverName: string;
      result: unknown;
      workspace: WorkspaceBootstrapResponse;
    }>('/api/mcp/test', {
      method: 'POST',
      body: JSON.stringify({ toolName, args, demoMode }),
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

  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#060911] text-slate-300 flex items-center justify-center gap-2 text-sm">
        <Loader2 className="w-4 h-4 animate-spin text-cyan-400" />
        <span>Initializing ThreatLens AI...</span>
      </div>
    );
  }

  if (!firebaseUser && !reviewerToken) {
    return (
      <LoginView
        onGoogleSignIn={handleGoogleSignIn}
        onReviewerSignIn={handleReviewerSignIn}
        onReviewerSetup={handleReviewerSetup}
        error={authError}
      />
    );
  }

  if (!workspace && loadingWorkspace) {
    return (
      <div className="min-h-screen bg-[#060911] text-slate-300 flex items-center justify-center gap-2 text-sm">
        <Loader2 className="w-4 h-4 animate-spin text-cyan-400" />
        <span>Loading ThreatLens AI PostgreSQL Workspace...</span>
      </div>
    );
  }

  if (!workspace) {
    return (
      <div className="min-h-screen bg-[#060911] text-slate-200 flex flex-col items-center justify-center p-6 gap-4 text-center">
        <div className="text-sm text-red-300 max-w-md">
          {globalError || 'Unable to connect to ThreatLens AI workspace.'}
        </div>
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={loadWorkspace}
            className="px-4 py-2 text-xs font-semibold bg-blue-600 hover:bg-blue-500 text-white rounded-lg"
          >
            Retry Connection
          </button>
          <button
            type="button"
            onClick={handleSignOut}
            className="px-4 py-2 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg"
          >
            Sign Out
          </button>
        </div>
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
  }[] = [
    { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { id: 'investigation', label: 'AI Investigation', icon: Bot },
    { id: 'alerts', label: 'Security Alerts', icon: Bell, count: workspace.alerts.length },
    { id: 'intel', label: 'Threat Intelligence', icon: Globe },
    { id: 'logs', label: 'Log Analysis', icon: FileSearch },
    { id: 'correlation', label: 'Event Correlation', icon: GitMerge },
    { id: 'mitre', label: 'MITRE ATT&CK', icon: BookOpen },
    { id: 'incidents', label: 'Incident Management', icon: FolderKanban, count: workspace.incidents.length },
    { id: 'approvals', label: 'Approval Center', icon: ShieldCheck, count: pendingApprovalsCount },
    { id: 'reports', label: 'Investigation Reports', icon: FileBarChart2 },
    { id: 'mcp', label: 'MCP Integrations', icon: Plug },
    { id: 'settings', label: 'Settings', icon: KeyRound },
    { id: 'users', label: 'User Management', icon: Users },
  ];

  const navigateToIncident = (incidentId: number, targetPage: NavPage = 'incidents') => {
    setSelectedIncidentId(incidentId);
    setActivePage(targetPage);
    setMobileMenuOpen(false);
  };

  return (
    <div className="min-h-screen bg-[#060911] text-slate-100 flex">
      {/* Mobile Sidebar Overlay */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 bg-black/70 z-40 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 w-64 bg-[#090E19] border-r border-slate-800/90 flex flex-col transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-14 px-5 border-b border-slate-800/90 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Shield className="w-5 h-5 text-cyan-400" aria-hidden="true" />
            <span className="font-display text-base font-bold tracking-tight text-slate-100">
              ThreatLens AI
            </span>
          </div>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            aria-label="Close sidebar"
            className="lg:hidden p-1 text-slate-400 hover:text-slate-100"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActivePage(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`w-full flex items-center justify-between px-3 py-2 text-xs font-medium rounded-lg transition-colors ${
                  active
                    ? 'bg-[#131C30] text-cyan-400'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-[#0D1320]'
                }`}
              >
                <span className="flex items-center gap-2.5 truncate">
                  <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span className="truncate">{item.label}</span>
                </span>
                {typeof item.count === 'number' && item.count > 0 && (
                  <span
                    className={`font-mono tabular-nums text-[11px] ${
                      item.id === 'approvals' ? 'text-amber-400 font-semibold' : 'text-slate-500'
                    }`}
                  >
                    {item.count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800/90 space-y-2 text-xs">
          <div className="text-slate-300 font-medium truncate">
            {workspace.user.displayName}
          </div>
          <div className="flex items-center justify-between text-[11px] text-slate-500">
            <span className="truncate">{workspace.user.email}</span>
            <span className="text-cyan-400 font-medium ml-2">{workspace.user.role}</span>
          </div>
          <button
            type="button"
            onClick={handleSignOut}
            className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs text-slate-300 bg-[#0D1320] hover:bg-slate-800 border border-slate-800 rounded-lg transition-colors"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar: Clean 3-Zone Header */}
        <header className="h-14 px-5 bg-[#090E19] border-b border-slate-800/90 flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden p-1.5 text-slate-400 hover:text-slate-100 rounded-lg bg-[#0D1320] border border-slate-800"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="min-w-0">
              <div className="text-sm font-semibold text-slate-100 truncate">
                {PAGE_LABELS[activePage]}
              </div>
              <div className="hidden md:block text-[11px] text-slate-500 truncate">
                Intelligent Threat Detection. Autonomous Investigation. Human-Controlled Response.
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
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
                    void handleRunInvestigation(targetIncident.id, targetIncident.isDemo);
                  } else {
                    setActivePage('alerts');
                  }
                } else {
                  setActivePage('investigation');
                }
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap"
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
                  ? 'Run AI Investigation'
                  : 'AI Investigation'}
              </span>
            </button>
          </div>
        </header>

        {/* Page Body */}
        <main className="flex-1 p-5 md:p-6 overflow-y-auto">
          <div className="max-w-[1440px] mx-auto space-y-5">
            {globalError && (
              <div className="p-3.5 bg-red-950/50 border border-red-900/70 rounded-xl text-xs text-red-200 flex items-center justify-between gap-3">
                <span>{globalError}</span>
                <button
                  type="button"
                  onClick={() => setGlobalError(null)}
                  className="text-red-300 hover:text-white"
                >
                  Dismiss
                </button>
              </div>
            )}

            {activePage === 'dashboard' && (
              <DashboardView
                workspace={workspace}
                onLoadDemo={handleLoadDemo}
                onClearDemo={handleClearDemo}
                onNavigateIncident={(id) => navigateToIncident(id, 'incidents')}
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
                onLoadDemo={handleLoadDemo}
                onClearDemo={handleClearDemo}
                onUpdateReviewerConfig={handleUpdateReviewerConfig}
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
