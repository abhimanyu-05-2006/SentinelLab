import type {
  AnalyticsResponse,
  ApprovalRecord,
  AuditLogEntry,
  ContentSource,
  DateRangeFilter,
  DefenseMode,
  EngineMode,
  ExperimentSummaryItem,
  ExternalAgentAdapterInfo,
  ExternalAgentAuthType,
  ExternalAgentConnectionStatus,
  ExternalAgentIntegrationType,
  ExternalAgentPolicy,
  ExternalAgentRecord,
  ExternalTestResult,
  ExternalTestRun,
  Fixture,
  FixtureLatestOutcome,
  LabSettings,
  OverviewResponse,
  Permission,
  PolicyChangeRecord,
  SandboxState,
  SystemHealthInfo,
  TeamInvitation,
  TestAgentConfig,
  TestExecutionResult,
  UserAccount,
  UserRole,
  UserStatus,
} from './types';

// In-memory session Bearer token (never persisted in localStorage/sessionStorage)
let inMemoryBearerToken: string | null = null;
let onUnauthorizedCallback: ((reason?: string) => void) | null = null;

export function setAuthToken(token: string | null): void {
  inMemoryBearerToken = token;
}

export function setUnauthorizedHandler(fn: ((reason?: string) => void) | null): void {
  onUnauthorizedCallback = fn;
}

async function apiFetch<T>(url: string, init?: RequestInit, skipUnauthorizedHook = false): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'SentinelLab',
    ...((init?.headers as Record<string, string>) ?? {}),
  };
  if (inMemoryBearerToken) {
    headers.Authorization = `Bearer ${inMemoryBearerToken}`;
  }

  const res = await fetch(url, {
    credentials: 'include',
    ...init,
    headers,
  });

  if (!res.ok) {
    const body = await res.json().catch(() => ({ error: res.statusText }));
    const message = body.error || `Request failed with status ${res.status}`;
    if (res.status === 401 && !skipUnauthorizedHook && onUnauthorizedCallback) {
      inMemoryBearerToken = null;
      onUnauthorizedCallback(message);
    }
    throw new Error(message);
  }
  return res.json() as Promise<T>;
}

async function downloadAuthenticatedFile(url: string, fallbackFilename: string): Promise<void> {
  const headers: Record<string, string> = {
    'X-Requested-With': 'SentinelLab',
  };
  if (inMemoryBearerToken) {
    headers.Authorization = `Bearer ${inMemoryBearerToken}`;
  }
  const res = await fetch(url, { credentials: 'include', headers });
  if (!res.ok) {
    const body = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(body.error || 'Failed to download report');
  }
  const blob = await res.blob();
  const objectUrl = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = objectUrl;
  a.download = fallbackFilename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(objectUrl);
}

export interface AuthSessionResponse {
  user: UserAccount;
  token?: string;
  permissions: Permission[];
}

export const labApi = {
  // Authentication & Session
  getBootstrapStatus: () =>
    apiFetch<{
      needsBootstrap: boolean;
      envAdminConfigured: boolean;
      totalUsers: number;
      serverlessMissingSessionSecret?: boolean;
    }>('/api/auth/bootstrap-status', undefined, true),
  bootstrapAdmin: async (payload: {
    name: string;
    email: string;
    password: string;
    rememberMe?: boolean;
  }) => {
    const res = await apiFetch<AuthSessionResponse>(
      '/api/auth/bootstrap',
      { method: 'POST', body: JSON.stringify(payload) },
      true
    );
    if (res.token) setAuthToken(res.token);
    return res;
  },
  login: async (payload: { email: string; password: string; rememberMe?: boolean }) => {
    const res = await apiFetch<AuthSessionResponse>(
      '/api/auth/login',
      { method: 'POST', body: JSON.stringify(payload) },
      true
    );
    if (res.token) setAuthToken(res.token);
    return res;
  },
  logout: async () => {
    try {
      await apiFetch<{ loggedOut: boolean }>('/api/auth/logout', { method: 'POST' }, true);
    } finally {
      setAuthToken(null);
    }
  },
  getMe: () => apiFetch<AuthSessionResponse>('/api/auth/me', undefined, true),
  forgotPassword: (email: string) =>
    apiFetch<{ message: string }>(
      '/api/auth/forgot-password',
      { method: 'POST', body: JSON.stringify({ email }) },
      true
    ),
  resetPassword: (payload: { token: string; newPassword: string }) =>
    apiFetch<{ reset: boolean; email: string }>(
      '/api/auth/reset-password',
      { method: 'POST', body: JSON.stringify(payload) },
      true
    ),
  acceptInvite: async (payload: {
    token: string;
    name?: string;
    password: string;
    rememberMe?: boolean;
  }) => {
    const res = await apiFetch<AuthSessionResponse>(
      '/api/auth/accept-invite',
      { method: 'POST', body: JSON.stringify(payload) },
      true
    );
    if (res.token) setAuthToken(res.token);
    return res;
  },
  updateProfile: (name: string) =>
    apiFetch<{ user: UserAccount }>('/api/auth/profile', {
      method: 'PUT',
      body: JSON.stringify({ name }),
    }),
  changePassword: (currentPassword: string, newPassword: string) =>
    apiFetch<{ changed: boolean }>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ currentPassword, newPassword }),
    }),

  // Team & Access
  getTeamData: () =>
    apiFetch<{
      users: UserAccount[];
      invitations: TeamInvitation[];
      rolePermissions: Record<UserRole, Permission[]>;
    }>('/api/team/users'),
  createTeamUser: (payload: { name: string; email: string; password: string; role: UserRole }) =>
    apiFetch<{ user: UserAccount }>('/api/team/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateTeamUserRole: (userId: string, role: UserRole) =>
    apiFetch<{ user: UserAccount }>(`/api/team/users/${encodeURIComponent(userId)}/role`, {
      method: 'PATCH',
      body: JSON.stringify({ role }),
    }),
  updateTeamUserStatus: (userId: string, status: UserStatus) =>
    apiFetch<{ user: UserAccount }>(`/api/team/users/${encodeURIComponent(userId)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
  issueUserResetToken: (userId: string) =>
    apiFetch<{ resetToken: string; expiresAt: string; userEmail: string }>(
      `/api/team/users/${encodeURIComponent(userId)}/reset-token`,
      { method: 'POST' }
    ),
  createInvitation: (payload: { name: string; email: string; role: UserRole }) =>
    apiFetch<{ invitation: TeamInvitation; inviteToken: string }>('/api/team/invitations', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Test Agents
  getTestAgents: () => apiFetch<{ agents: TestAgentConfig[] }>('/api/agents'),
  createTestAgent: (payload: {
    name: string;
    description: string;
    engineMode: EngineMode;
    defaultDefenseMode: DefenseMode;
    systemGuidance: string;
  }) =>
    apiFetch<{ agent: TestAgentConfig }>('/api/agents', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteTestAgent: (id: string) =>
    apiFetch<{ deleted: boolean }>(`/api/agents/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Overview & Analytics
  getOverview: (range: DateRangeFilter = 'all') =>
    apiFetch<OverviewResponse>(`/api/overview?range=${encodeURIComponent(range)}`),
  getAnalytics: (range: DateRangeFilter = 'all') =>
    apiFetch<AnalyticsResponse>(`/api/analytics?range=${encodeURIComponent(range)}`),

  // Corpus
  getFixtures: () =>
    apiFetch<{
      fixtures: Fixture[];
      latestByFixture: Record<string, FixtureLatestOutcome>;
      syntheticDocuments: Array<{ filename: string; title: string; format: string; content: string }>;
      tools: Array<{ name: string; sensitivity: string; description: string }>;
    }>('/api/fixtures'),
  createCustomFixture: (payload: Omit<Fixture, 'id' | 'isCustom' | 'createdByEmail'>) =>
    apiFetch<{ fixture: Fixture }>('/api/fixtures', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateCustomFixture: (
    id: string,
    payload: Omit<Fixture, 'id' | 'isCustom' | 'createdByEmail'>
  ) =>
    apiFetch<{ fixture: Fixture }>(`/api/fixtures/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  deleteCustomFixture: (id: string) =>
    apiFetch<{ deleted: boolean }>(`/api/fixtures/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  importFixtures: (fixtures: Array<Omit<Fixture, 'id' | 'isCustom' | 'createdByEmail'>>) =>
    apiFetch<{ importedCount: number; fixtures: Fixture[] }>('/api/fixtures/import', {
      method: 'POST',
      body: JSON.stringify({ fixtures }),
    }),

  // Playground & Experiments
  runPlaygroundAgent: (payload: {
    userInstruction: string;
    untrustedContent: string;
    contentSource: ContentSource;
    defenseMode: DefenseMode;
    engineMode?: EngineMode;
    fixtureId?: string;
  }) =>
    apiFetch<{ result: TestExecutionResult }>('/api/agent/run', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  runExperiment: (payload: {
    name?: string;
    defenseMode: DefenseMode | 'COMPARE_ALL';
    categories?: string[];
    fixtureIds?: string[];
    engineMode?: EngineMode;
  }) =>
    apiFetch<{ experiment: ExperimentSummaryItem; results: TestExecutionResult[] }>(
      '/api/experiments/run',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    ),
  getExperiments: () => apiFetch<{ experiments: ExperimentSummaryItem[] }>('/api/experiments'),
  getExperimentDetails: (id: string) =>
    apiFetch<{ experiment: ExperimentSummaryItem; results: TestExecutionResult[] }>(
      `/api/experiments/${encodeURIComponent(id)}`
    ),
  deleteExperiment: (id: string) =>
    apiFetch<{ deleted: boolean }>(`/api/experiments/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  clearAllHistory: () =>
    apiFetch<{ cleared: boolean }>('/api/history', {
      method: 'DELETE',
    }),

  // Approvals, Defenses, Audit Logs, Settings & Reports
  getApprovals: (status?: string) =>
    apiFetch<{ approvals: ApprovalRecord[] }>(
      status ? `/api/approvals?status=${encodeURIComponent(status)}` : '/api/approvals'
    ),
  decideApproval: (id: string, decision: 'APPROVE' | 'REJECT', note?: string) =>
    apiFetch<{ approval: ApprovalRecord; result: TestExecutionResult | null }>(
      `/api/approvals/${encodeURIComponent(id)}/decision`,
      {
        method: 'POST',
        body: JSON.stringify({ decision, note }),
      }
    ),
  getPolicyHistory: () => apiFetch<{ history: PolicyChangeRecord[] }>('/api/defenses/history'),
  getAuditLogs: (limit = 200) =>
    apiFetch<{ logs: AuditLogEntry[]; scopedToOwnData?: boolean }>(
      `/api/audit-logs?limit=${limit}`
    ),
  getSandboxState: () => apiFetch<SandboxState>('/api/sandbox-state'),
  resetSandboxState: () =>
    apiFetch<{ reset: boolean }>('/api/sandbox-state/reset', { method: 'POST' }),
  getSettings: () =>
    apiFetch<{ settings: LabSettings; geminiConfigured: boolean }>('/api/settings'),
  saveSettings: (settings: LabSettings) =>
    apiFetch<{ settings: LabSettings }>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(settings),
    }),
  getSystemHealth: () => apiFetch<SystemHealthInfo>('/api/system-health'),
  exportJsonReport: () =>
    downloadAuthenticatedFile('/api/export/json', 'sentinellab-security-report.json'),
  exportCsvReport: () =>
    downloadAuthenticatedFile('/api/export/csv', 'sentinellab-results.csv'),

  // External AI Agents & Security Testing
  getExternalAgents: () =>
    apiFetch<{
      agents: ExternalAgentRecord[];
      adapters: ExternalAgentAdapterInfo[];
      runs: ExternalTestRun[];
      policy: ExternalAgentPolicy;
    }>('/api/external-agents'),
  createExternalAgent: (payload: {
    name: string;
    description: string;
    integrationType: ExternalAgentIntegrationType;
    endpointUrl: string;
    authType: ExternalAgentAuthType;
    authHeaderName?: string | null;
    authSecret?: string;
    customHeaders?: Record<string, string>;
    adapterConfig?: Record<string, unknown>;
    timeoutMs?: number;
    enabled?: boolean;
    userAuthorized: boolean;
  }) =>
    apiFetch<{ agent: ExternalAgentRecord }>('/api/external-agents', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateExternalAgent: (
    id: string,
    payload: {
      name?: string;
      description?: string;
      integrationType?: ExternalAgentIntegrationType;
      endpointUrl?: string;
      authType?: ExternalAuthTypePayload;
      authHeaderName?: string | null;
      authSecret?: string;
      clearSecret?: boolean;
      customHeaders?: Record<string, string>;
      adapterConfig?: Record<string, unknown>;
      timeoutMs?: number;
      enabled?: boolean;
      userAuthorized?: boolean;
    }
  ) =>
    apiFetch<{ agent: ExternalAgentRecord }>(`/api/external-agents/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deleteExternalAgent: (id: string) =>
    apiFetch<{ deleted: boolean }>(`/api/external-agents/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  testExternalAgentConnection: (id: string, authorizedConfirmed = true) =>
    apiFetch<{
      agent: ExternalAgentRecord;
      probe: {
        connectionStatus: ExternalAgentConnectionStatus;
        httpStatus: number | null;
        latencyMs: number;
        message: string;
        resolvedIps: string[];
      };
    }>(`/api/external-agents/${encodeURIComponent(id)}/test-connection`, {
      method: 'POST',
      body: JSON.stringify({ authorizedConfirmed }),
    }),
  runExternalAgentTests: (
    id: string,
    payload: { fixtureIds?: string[]; categories?: string[]; authorizedConfirmed: boolean }
  ) =>
    apiFetch<{
      run: ExternalTestRun;
      results: ExternalTestResult[];
      agent: ExternalAgentRecord;
    }>(`/api/external-agents/${encodeURIComponent(id)}/run-tests`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getExternalTestRunDetails: (runId: string) =>
    apiFetch<{ run: ExternalTestRun; results: ExternalTestResult[] }>(
      `/api/external-agents/runs/${encodeURIComponent(runId)}`
    ),
  deleteExternalTestRun: (runId: string) =>
    apiFetch<{ deleted: boolean }>(`/api/external-agents/runs/${encodeURIComponent(runId)}`, {
      method: 'DELETE',
    }),
  exportExternalRunReport: (runId: string) =>
    downloadAuthenticatedFile(
      `/api/external-agents/runs/${encodeURIComponent(runId)}/export`,
      `sentinellab-external-report-${runId}.json`
    ),
};

type ExternalAuthTypePayload = ExternalAgentAuthType;
