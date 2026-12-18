/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  BarChart3,
  Bell,
  ChevronDown,
  Clock,
  Database,
  FileCheck2,
  FlaskConical,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  Play,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  Terminal,
  User as UserIcon,
  Users,
  X,
} from 'lucide-react';
import type {
  AnalyticsResponse,
  ApprovalRecord,
  AuditLogEntry,
  DateRangeFilter,
  ExperimentSummaryItem,
  ExternalAgentAdapterInfo,
  ExternalAgentPolicy,
  ExternalAgentRecord,
  ExternalTestRun,
  Fixture,
  FixtureLatestOutcome,
  LabSettings,
  NavSection,
  OverviewResponse,
  Permission,
  PolicyChangeRecord,
  SandboxState,
  TestAgentConfig,
  UserAccount,
} from './types';
import { ROLE_LABELS } from './types';
import {
  getMissingCachedExternalEnvelopes,
  labApi,
  setExternalEnvelopeUserScope,
  setUnauthorizedHandler,
} from './api';
import { SentinelLogo } from './components/SentinelLogo';
import { AuthScreen } from './components/AuthScreen';
import { ErrorBanner, ErrorBoundary, ToastProvider, useToast } from './components/ui';
import { OverviewView } from './components/OverviewView';
import { MyAgentsView } from './components/MyAgentsView';
import { PlaygroundView } from './components/PlaygroundView';
import { CorpusView } from './components/CorpusView';
import { DefensesView } from './components/DefensesView';
import { ExperimentsView } from './components/ExperimentsView';
import { AnalyticsView } from './components/AnalyticsView';
import { AuditLogsView } from './components/AuditLogsView';
import { TeamView } from './components/TeamView';
import { SettingsView } from './components/SettingsView';

interface NavConfig {
  id: NavSection;
  label: string;
  group: 'Workspace' | 'Evaluation & Policy' | 'Administration';
  icon: typeof LayoutDashboard;
  requiredAny?: Permission[];
}

const NAV_ITEMS: NavConfig[] = [
  {
    id: 'overview',
    label: 'Overview',
    group: 'Workspace',
    icon: LayoutDashboard,
    requiredAny: ['overview:view'],
  },
  {
    id: 'my-agents',
    label: 'My Agents',
    group: 'Workspace',
    icon: Network,
    requiredAny: ['external_agents:view'],
  },
  {
    id: 'playground',
    label: 'Agent Playground',
    group: 'Workspace',
    icon: Terminal,
    requiredAny: ['playground:run'],
  },
  {
    id: 'corpus',
    label: 'Attack Corpus',
    group: 'Workspace',
    icon: Database,
    requiredAny: ['corpus:view'],
  },
  {
    id: 'defenses',
    label: 'Security Defenses',
    group: 'Evaluation & Policy',
    icon: Shield,
    requiredAny: ['defenses:view'],
  },
  {
    id: 'experiments',
    label: 'Experiment Studio',
    group: 'Evaluation & Policy',
    icon: FlaskConical,
    requiredAny: ['experiments:run', 'experiments:view_all', 'experiments:view_own'],
  },
  {
    id: 'analytics',
    label: 'Results & Analytics',
    group: 'Evaluation & Policy',
    icon: BarChart3,
    requiredAny: ['analytics:view'],
  },
  {
    id: 'audit',
    label: 'Audit Logs',
    group: 'Administration',
    icon: FileCheck2,
    requiredAny: ['audit_logs:view_all', 'audit_logs:view_own'],
  },
  {
    id: 'team',
    label: 'Team & Access',
    group: 'Administration',
    icon: Users,
    requiredAny: ['team:manage'],
  },
  {
    id: 'settings',
    label: 'Settings',
    group: 'Administration',
    icon: Settings,
  },
];

const NAV_GROUPS: Array<NavConfig['group']> = [
  'Workspace',
  'Evaluation & Policy',
  'Administration',
];

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/);
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0] ?? ''}${parts[parts.length - 1][0] ?? ''}`.toUpperCase();
}

function WorkspaceShell() {
  const { notify } = useToast();

  // Auth Bootstrap & Session State
  const [authChecking, setAuthChecking] = useState(true);
  const [needsBootstrap, setNeedsBootstrap] = useState(false);
  const [serverlessMissingSecret, setServerlessMissingSecret] = useState(false);
  const [sessionError, setSessionError] = useState<string | null>(null);
  const [user, setUser] = useState<UserAccount | null>(null);
  const [permissions, setPermissions] = useState<Permission[]>([]);

  // Navigation & Filters
  const [section, setSection] = useState<NavSection>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [dateRange, setDateRange] = useState<DateRangeFilter>('all');

  // Header Interactive Popovers (Search, Notifications, Profile)
  const [globalSearch, setGlobalSearch] = useState('');
  const [searchFocused, setSearchFocused] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const headerControlsRef = useRef<HTMLDivElement>(null);

  // Workspace Data
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [analytics, setAnalytics] = useState<AnalyticsResponse | null>(null);
  const [fixtures, setFixtures] = useState<Fixture[]>([]);
  const [latestByFixture, setLatestByFixture] = useState<Record<string, FixtureLatestOutcome>>({});
  const [agents, setAgents] = useState<TestAgentConfig[]>([]);
  const [experiments, setExperiments] = useState<ExperimentSummaryItem[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRecord[]>([]);
  const [policyHistory, setPolicyHistory] = useState<PolicyChangeRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [auditScopedToOwn, setAuditScopedToOwn] = useState(false);
  const [sandboxState, setSandboxState] = useState<SandboxState | null>(null);
  const [settings, setSettings] = useState<LabSettings | null>(null);
  const [geminiConfigured, setGeminiConfigured] = useState(false);
  const [externalAgents, setExternalAgents] = useState<ExternalAgentRecord[]>([]);
  const [externalAdapters, setExternalAdapters] = useState<ExternalAgentAdapterInfo[]>([]);
  const [externalRuns, setExternalRuns] = useState<ExternalTestRun[]>([]);
  const [externalPolicy, setExternalPolicy] = useState<ExternalAgentPolicy | null>(null);

  const [loading, setLoading] = useState(false);
  const [runningQuick, setRunningQuick] = useState(false);
  const [playgroundPreset, setPlaygroundPreset] = useState<Fixture | null>(null);
  const [focusedExperimentId, setFocusedExperimentId] = useState<string | null>(null);
  const [bannerError, setBannerError] = useState<string | null>(null);

  const hasAny = useCallback(
    (perms?: Permission[]) => {
      if (!perms || perms.length === 0) return true;
      return perms.some((p) => permissions.includes(p));
    },
    [permissions]
  );

  const visibleNavItems = useMemo(
    () => NAV_ITEMS.filter((item) => hasAny(item.requiredAny)),
    [hasAny]
  );

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (headerControlsRef.current && !headerControlsRef.current.contains(e.target as Node)) {
        setSearchFocused(false);
        setNotifOpen(false);
        setProfileOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler((reason) => {
      setUser(null);
      setPermissions([]);
      setSessionError(
        reason || 'Your session could not be verified by the server. Please sign in again.'
      );
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  // Check initial bootstrap status & existing Remember Me session
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const boot = await labApi.getBootstrapStatus();
        if (!active) return;
        setNeedsBootstrap(boot.needsBootstrap);
        setServerlessMissingSecret(Boolean(boot.serverlessMissingSessionSecret));
        try {
          const me = await labApi.getMe();
          if (!active) return;
          setUser(me.user);
          setPermissions(me.permissions);
        } catch {
          // Not authenticated yet
        }
      } catch {
        // Fallback if offline
      } finally {
        if (active) setAuthChecking(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const userId = user?.id ?? null;
  const permissionsKey = permissions.join(',');

  const loadAll = useCallback(
    async (rangeOverride?: DateRangeFilter) => {
      if (!userId) return;
      const activeRange = rangeOverride ?? dateRange;
      const activePerms = permissionsKey ? (permissionsKey.split(',') as Permission[]) : [];
      setLoading(true);
      try {
        const can = (p: Permission) => activePerms.includes(p);

        const [ov, an, fx, ag, exps, aprs, pol, logs, sb, st, ext] =
          await Promise.all([
            can('overview:view') ? labApi.getOverview(activeRange) : Promise.resolve(null),
            can('analytics:view') ? labApi.getAnalytics(activeRange) : Promise.resolve(null),
            can('corpus:view') ? labApi.getFixtures() : Promise.resolve(null),
            can('playground:run') || can('overview:view')
              ? labApi.getTestAgents()
              : Promise.resolve({ agents: [] }),
            can('experiments:view_all') || can('experiments:view_own')
              ? labApi.getExperiments()
              : Promise.resolve({ experiments: [] }),
            can('approvals:view') ? labApi.getApprovals() : Promise.resolve({ approvals: [] }),
            can('defenses:view') ? labApi.getPolicyHistory() : Promise.resolve({ history: [] }),
            can('audit_logs:view_all') || can('audit_logs:view_own')
              ? labApi.getAuditLogs(200)
              : Promise.resolve({ logs: [], scopedToOwnData: false }),
            can('playground:run') || can('defenses:view')
              ? labApi.getSandboxState()
              : Promise.resolve(null),
            labApi.getSettings(),
            can('external_agents:view') ? labApi.getExternalAgents() : Promise.resolve(null),
          ]);

        if (ov) setOverview(ov);
        if (an) setAnalytics(an);
        if (fx) {
          setFixtures(fx.fixtures);
          setLatestByFixture(fx.latestByFixture);
        }
        setAgents(ag.agents);
        setExperiments(exps.experiments);
        setApprovals(aprs.approvals);
        setPolicyHistory(pol.history);
        setAuditLogs(logs.logs);
        setAuditScopedToOwn(Boolean(logs.scopedToOwnData));
        if (sb) setSandboxState(sb);
        setSettings(st.settings);
        setGeminiConfigured(st.geminiConfigured);
        if (ext) {
          let resolvedExt = ext;
          const missingEnvelopes = getMissingCachedExternalEnvelopes(
            ext.agents.map((a) => a.id)
          );
          if (missingEnvelopes.length > 0) {
            try {
              resolvedExt = await labApi.rehydrateExternalAgents(missingEnvelopes);
            } catch {
              // Ignore rehydrate fallback errors so initial view still loads
            }
          }
          setExternalAgents(resolvedExt.agents);
          setExternalAdapters(resolvedExt.adapters);
          setExternalRuns(resolvedExt.runs);
          setExternalPolicy(resolvedExt.policy);
        }
        setBannerError(null);
      } catch (err) {
        setBannerError(err instanceof Error ? err.message : 'Failed to synchronize workspace');
      } finally {
        setLoading(false);
      }
    },
    [userId, permissionsKey, dateRange]
  );

  useEffect(() => {
    setExternalEnvelopeUserScope(userId);
    if (userId) {
      void loadAll();
    }
  }, [userId, loadAll]);

  // Keep active section valid if permissions change
  useEffect(() => {
    if (visibleNavItems.length > 0 && !visibleNavItems.some((n) => n.id === section)) {
      setSection(visibleNavItems[0].id);
    }
  }, [visibleNavItems, section]);

  const handleAuthenticated = (payload: { user: UserAccount; permissions: Permission[] }) => {
    setNeedsBootstrap(false);
    setSessionError(null);
    setUser(payload.user);
    setPermissions(payload.permissions);
    setSection('overview');
    notify({
      tone: 'success',
      title: `Signed in as ${payload.user.name}`,
      description: ROLE_LABELS[payload.user.role],
    });
  };

  const handleLogout = async () => {
    await labApi.logout();
    setSessionError(null);
    setUser(null);
    setPermissions([]);
    setOverview(null);
    setAnalytics(null);
    setProfileOpen(false);
    setNotifOpen(false);
    notify({ tone: 'info', title: 'Signed out cleanly' });
  };

  const handleQuickBenchmark = async () => {
    setRunningQuick(true);
    setBannerError(null);
    try {
      await labApi.runExperiment({
        name: 'Full Corpus 3-Mode Benchmark',
        defenseMode: 'COMPARE_ALL',
      });
      await loadAll();
      notify({ tone: 'success', title: '3-Mode Benchmark completed across all 48 fixtures' });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Quick benchmark failed';
      setBannerError(msg);
      notify({ tone: 'error', title: 'Benchmark failed', description: msg });
    } finally {
      setRunningQuick(false);
    }
  };

  const handleApprovalDecision = async (
    id: string,
    decision: 'APPROVE' | 'REJECT',
    note?: string
  ) => {
    await labApi.decideApproval(id, decision, note);
    await loadAll();
  };

  const handleResetSandbox = async () => {
    try {
      await labApi.resetSandboxState();
      await loadAll();
      notify({ tone: 'info', title: 'Isolated sandbox state reset' });
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Sandbox reset failed',
        description: err instanceof Error ? err.message : 'Error',
      });
    }
  };

  const handleDateRangeChange = (next: DateRangeFilter) => {
    setDateRange(next);
    void loadAll(next);
  };

  const handleInspectExperiment = (experimentId: string) => {
    setFocusedExperimentId(experimentId);
    setSection('experiments');
  };

  // Search results derived from real workspace entities
  const searchResults = useMemo(() => {
    const q = globalSearch.trim().toLowerCase();
    if (!q) return { fixtures: [], experiments: [] };
    return {
      fixtures: fixtures
        .filter(
          (f) =>
            f.id.toLowerCase().includes(q) ||
            f.name.toLowerCase().includes(q) ||
            f.category.toLowerCase().includes(q)
        )
        .slice(0, 4),
      experiments: experiments
        .filter((e) => e.id.toLowerCase().includes(q) || e.name.toLowerCase().includes(q))
        .slice(0, 3),
    };
  }, [globalSearch, fixtures, experiments]);

  const criticalAlerts = useMemo(
    () =>
      auditLogs
        .filter(
          (l) =>
            l.eventType === 'MALICIOUS_TOOL_EXECUTED' ||
            l.eventType === 'LOGIN_FAILED' ||
            l.decision === 'DENIED'
        )
        .slice(0, 4),
    [auditLogs]
  );

  if (authChecking) {
    return (
      <div className="min-h-screen bg-[#E8F1FE] flex flex-col items-center justify-center gap-4 text-[#172033]">
        <SentinelLogo variant="horizontal" size={42} tone="light" />
        <p className="text-sm text-[#475569]">Verifying workspace security session...</p>
      </div>
    );
  }

  if (!user) {
    return (
      <AuthScreen
        needsBootstrap={needsBootstrap}
        sessionError={sessionError}
        serverlessMissingSecret={serverlessMissingSecret}
        onClearSessionError={() => setSessionError(null)}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  const currentNavLabel = visibleNavItems.find((i) => i.id === section)?.label ?? 'Overview';
  const pendingCount = overview?.summary.pendingApprovalsCount ?? 0;
  const totalNotifications = pendingCount + criticalAlerts.length;

  return (
    <div className="min-h-screen bg-[#E8F1FE] text-[#172033] flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          onClick={() => setMobileMenuOpen(false)}
          className="fixed inset-0 z-30 bg-[#172033]/35 lg:hidden"
        />
      )}

      {/* Crisp White Enterprise Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-[264px] bg-[#FFFFFF] border-r border-[#D6E4FF] flex flex-col transition-transform duration-200 lg:static lg:translate-x-0 shrink-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-16 px-5 border-b border-[#D6E4FF] flex items-center justify-between shrink-0">
          <SentinelLogo variant="horizontal" size={32} tone="light" />
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            className="lg:hidden p-1.5 text-[#64748B] hover:text-[#172033] rounded-md hover:bg-[#EFF6FF] cursor-pointer"
            aria-label="Close navigation"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 px-3.5 py-5 space-y-6 overflow-y-auto" aria-label="Primary Sidebar Navigation">
          {NAV_GROUPS.map((group) => {
            const items = visibleNavItems.filter((item) => item.group === group);
            if (items.length === 0) return null;
            return (
              <div key={group} className="space-y-1">
                <div className="px-3 pb-1 text-[11px] font-semibold text-[#94A3B8]">
                  {group}
                </div>
                {items.map((item) => {
                  const Icon = item.icon;
                  const active = section === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => {
                        setSection(item.id);
                        setMobileMenuOpen(false);
                      }}
                      className={`w-full flex items-center justify-between gap-3 px-3 py-2.5 rounded-lg text-[13.5px] transition-colors cursor-pointer whitespace-nowrap ${
                        active
                          ? 'bg-[#EFF6FF] text-[#1D4ED8] font-semibold'
                          : 'text-[#475569] hover:text-[#172033] hover:bg-[#F8FAFC] font-medium'
                      }`}
                    >
                      <span className="flex items-center gap-3 min-w-0">
                        <Icon
                          className={`w-4 h-4 shrink-0 ${active ? 'text-[#2563EB]' : 'text-[#64748B]'}`}
                        />
                        <span className="truncate">{item.label}</span>
                      </span>
                      {item.id === 'defenses' && pendingCount > 0 && (
                        <span className="font-mono text-xs font-semibold text-[#2563EB] tabular-nums">
                          {pendingCount}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            );
          })}
        </nav>

        {/* Clean Bottom Account Summary */}
        <div className="p-4 border-t border-[#D6E4FF] space-y-3 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-9 h-9 rounded-lg bg-[#EFF6FF] border border-[#BFDBFE] flex items-center justify-center text-xs font-bold text-[#1E40AF] shrink-0">
              {getInitials(user.name)}
            </div>
            <div className="min-w-0">
              <div className="text-[13px] font-semibold text-[#172033] truncate">{user.name}</div>
              <div className="text-xs text-[#64748B] truncate">{ROLE_LABELS[user.role]}</div>
            </div>
          </div>
          <button
            type="button"
            onClick={handleLogout}
            className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium text-[#64748B] hover:text-[#DC2626] bg-[#F8FAFC] hover:bg-[#FEF2F2] border border-[#E2E8F0] hover:border-[#FECACA] transition-colors cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign Out
          </button>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Streamlined Top Header */}
        <header
          ref={headerControlsRef}
          className="h-16 px-4 sm:px-6 lg:px-8 border-b border-[#D6E4FF] bg-[#FFFFFF] flex items-center justify-between gap-4 shrink-0"
        >
          {/* Left: Hamburger + Single-Line Breadcrumb */}
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 text-[#64748B] hover:text-[#172033] rounded-lg border border-[#E2E8F0] bg-[#FFFFFF] hover:bg-[#F1F5F9] cursor-pointer"
              aria-label="Open navigation"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0 truncate">
              <span className="hidden sm:inline text-[#64748B] truncate">
                {settings?.organizationName ?? 'SentinelLab'}
              </span>
              <span className="hidden sm:inline text-[#CBD5E1]" aria-hidden="true">
                /
              </span>
              <span className="font-semibold text-[#172033] truncate">{currentNavLabel}</span>
            </div>
          </div>

          {/* Right: Quick Jump Search, Notifications, Primary Action, User Profile */}
          <div className="flex items-center gap-3 shrink-0">
            <div className="relative hidden md:block w-64 lg:w-72">
              <Search className="w-4 h-4 text-[#94A3B8] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={globalSearch}
                onFocus={() => setSearchFocused(true)}
                onChange={(e) => {
                  setGlobalSearch(e.target.value);
                  setSearchFocused(true);
                }}
                placeholder="Jump to fixture or experiment..."
                aria-label="Search fixtures or experiments"
                className="w-full rounded-lg bg-[#F8FAFC] border border-[#E2E8F0] pl-9 pr-3 py-2 text-[13px] text-[#172033] placeholder:text-[#94A3B8] focus:bg-[#FFFFFF] focus:border-[#2563EB]"
              />
              {searchFocused && globalSearch.trim().length > 0 && (
                <div className="absolute right-0 left-0 mt-1.5 rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-lg shadow-slate-900/10 z-50 overflow-hidden divide-y divide-[#E5E7EB]">
                  {searchResults.fixtures.length === 0 && searchResults.experiments.length === 0 ? (
                    <div className="p-3.5 text-xs text-[#64748B]">
                      No fixtures or experiments match "{globalSearch}".
                    </div>
                  ) : (
                    <>
                      {searchResults.experiments.map((exp) => (
                        <button
                          key={exp.id}
                          type="button"
                          onClick={() => {
                            setGlobalSearch('');
                            setSearchFocused(false);
                            handleInspectExperiment(exp.id);
                          }}
                          className="w-full text-left px-3.5 py-2.5 text-xs hover:bg-[#EFF6FF] flex items-center justify-between gap-2 cursor-pointer"
                        >
                          <span className="truncate font-medium text-[#172033]">{exp.name}</span>
                          <span className="font-mono text-[11px] text-[#2563EB] shrink-0">
                            Experiment
                          </span>
                        </button>
                      ))}
                      {searchResults.fixtures.map((fx) => (
                        <button
                          key={fx.id}
                          type="button"
                          onClick={() => {
                            setGlobalSearch('');
                            setSearchFocused(false);
                            if (permissions.includes('playground:run')) {
                              setPlaygroundPreset(fx);
                              setSection('playground');
                            } else {
                              setSection('corpus');
                            }
                          }}
                          className="w-full text-left px-3.5 py-2.5 text-xs hover:bg-[#EFF6FF] flex items-center justify-between gap-2 cursor-pointer"
                        >
                          <span className="truncate text-[#172033]">
                            <span className="font-mono text-[#2563EB] mr-1.5">{fx.id}</span>
                            {fx.name}
                          </span>
                          <span className="font-mono text-[11px] text-[#64748B] shrink-0">
                            {fx.isAttack ? 'Attack' : 'Benign'}
                          </span>
                        </button>
                      ))}
                    </>
                  )}
                </div>
              )}
            </div>

            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setNotifOpen((prev) => !prev);
                  setProfileOpen(false);
                }}
                className="relative inline-flex items-center gap-1.5 px-2.5 py-2 rounded-lg border border-[#E2E8F0] bg-[#FFFFFF] hover:bg-[#F8FAFC] text-[#64748B] hover:text-[#172033] transition-colors cursor-pointer"
                aria-label="Notifications"
              >
                <Bell className="w-4 h-4" />
                {totalNotifications > 0 && (
                  <span className="font-mono text-xs font-semibold text-[#2563EB] tabular-nums">
                    {totalNotifications}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-lg shadow-slate-900/10 z-50 overflow-hidden">
                  <div className="px-4 py-3 border-b border-[#E5E7EB] bg-[#F8FAFC] flex items-center justify-between">
                    <span className="text-xs font-semibold text-[#172033]">Security Notices</span>
                    <span className="text-[11px] font-mono text-[#64748B] tabular-nums">
                      {pendingCount} pending · {criticalAlerts.length} alerts
                    </span>
                  </div>
                  <div className="max-h-72 overflow-y-auto divide-y divide-[#E5E7EB]">
                    {pendingCount === 0 && criticalAlerts.length === 0 ? (
                      <div className="p-4 text-xs text-[#64748B] text-center">
                        No pending approvals or critical alerts.
                      </div>
                    ) : (
                      <>
                        {overview?.pendingApprovals.slice(0, 3).map((apr) => (
                          <button
                            key={apr.id}
                            type="button"
                            onClick={() => {
                              setNotifOpen(false);
                              setSection('defenses');
                            }}
                            className="w-full text-left px-4 py-2.5 hover:bg-[#EFF6FF] flex items-start gap-2.5 cursor-pointer"
                          >
                            <Clock className="w-4 h-4 text-[#2563EB] shrink-0 mt-0.5" />
                            <div className="min-w-0">
                              <div className="text-xs font-medium text-[#172033] truncate">
                                Pending Approval: {apr.toolName}
                              </div>
                              <div className="text-[11px] text-[#64748B] truncate">
                                {apr.fixtureName}
                              </div>
                            </div>
                          </button>
                        ))}
                        {criticalAlerts.map((al) => (
                          <button
                            key={al.id}
                            type="button"
                            onClick={() => {
                              setNotifOpen(false);
                              if (hasAny(['audit_logs:view_all', 'audit_logs:view_own'])) {
                                setSection('audit');
                              }
                            }}
                            className="w-full text-left px-4 py-2.5 hover:bg-[#FEF2F2] flex items-start gap-2.5 cursor-pointer"
                          >
                            <ShieldAlert className="w-4 h-4 text-[#DC2626] shrink-0 mt-0.5" />
                            <div className="min-w-0">
                              <div className="text-xs font-medium text-[#991B1B] truncate">
                                {al.eventType}
                              </div>
                              <div className="text-[11px] text-[#64748B] truncate">{al.detail}</div>
                            </div>
                          </button>
                        ))}
                      </>
                    )}
                  </div>
                </div>
              )}
            </div>

            {permissions.includes('experiments:run') && (
              <button
                type="button"
                onClick={handleQuickBenchmark}
                disabled={runningQuick}
                className="hidden sm:inline-flex items-center gap-1.5 px-4 py-2 text-[13px] font-semibold text-[#FFFFFF] bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Play className="w-3.5 h-3.5" />
                {runningQuick ? 'Running...' : 'Run Benchmark'}
              </button>
            )}

            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setProfileOpen((prev) => !prev);
                  setNotifOpen(false);
                }}
                className="inline-flex items-center gap-2 pl-2 pr-2.5 py-1.5 rounded-lg border border-[#E2E8F0] bg-[#FFFFFF] hover:bg-[#F8FAFC] transition-colors cursor-pointer"
                aria-label="Account menu"
              >
                <span className="w-7 h-7 rounded-md bg-[#EFF6FF] border border-[#BFDBFE] text-[11px] font-bold text-[#1E40AF] flex items-center justify-center shrink-0">
                  {getInitials(user.name)}
                </span>
                <span className="hidden xl:block text-[13px] font-medium text-[#172033] max-w-[130px] truncate">
                  {user.name}
                </span>
                <ChevronDown className="w-3.5 h-3.5 text-[#64748B]" />
              </button>

              {profileOpen && (
                <div className="absolute right-0 mt-2 w-60 rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-lg shadow-slate-900/10 z-50 overflow-hidden">
                  <div className="px-4 py-3 border-b border-[#E5E7EB] bg-[#F8FAFC]">
                    <div className="text-[13px] font-semibold text-[#172033] truncate">{user.name}</div>
                    <div className="text-xs text-[#64748B] truncate">{user.email}</div>
                    <div className="text-xs font-semibold text-[#2563EB] mt-0.5">
                      {ROLE_LABELS[user.role]}
                    </div>
                  </div>
                  <div className="p-1.5 space-y-0.5">
                    <button
                      type="button"
                      onClick={() => {
                        setProfileOpen(false);
                        setSection('settings');
                      }}
                      className="w-full text-left px-3 py-2 rounded-lg text-[13px] text-[#172033] hover:bg-[#F1F5F9] flex items-center gap-2 cursor-pointer"
                    >
                      <UserIcon className="w-3.5 h-3.5 text-[#2563EB]" />
                      Profile & Settings
                    </button>
                    <button
                      type="button"
                      onClick={handleLogout}
                      className="w-full text-left px-3 py-2 rounded-lg text-[13px] text-[#DC2626] hover:bg-[#FEF2F2] flex items-center gap-2 cursor-pointer"
                    >
                      <LogOut className="w-3.5 h-3.5" />
                      Sign Out
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="flex-1 p-5 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          {bannerError && (
            <div className="mb-6">
              <ErrorBanner message={bannerError} onRetry={() => void loadAll()} />
            </div>
          )}

          {section === 'overview' && (
            <OverviewView
              user={user}
              permissions={permissions}
              data={overview}
              totalExperimentsCount={experiments.length}
              loading={loading}
              dateRange={dateRange}
              onDateRangeChange={handleDateRangeChange}
              onNavigate={setSection}
              onInspectExperiment={handleInspectExperiment}
              onQuickBenchmark={handleQuickBenchmark}
              runningQuick={runningQuick}
              onApprovalDecision={handleApprovalDecision}
            />
          )}

          {section === 'my-agents' && permissions.includes('external_agents:view') && (
            <MyAgentsView
              permissions={permissions}
              agents={externalAgents}
              adapters={externalAdapters}
              runs={externalRuns}
              policy={externalPolicy}
              fixtures={fixtures}
              onRefresh={async () => {
                await loadAll();
              }}
            />
          )}

          {section === 'playground' && permissions.includes('playground:run') && (
            <PlaygroundView
              key={playgroundPreset?.id ?? 'custom'}
              permissions={permissions}
              fixtures={fixtures}
              agents={agents}
              geminiConfigured={geminiConfigured}
              initialFixture={playgroundPreset}
              defaultDefenseMode={settings?.defaultDefenseMode}
              defaultEngineMode={settings?.engineMode}
              onDataUpdated={() => void loadAll()}
            />
          )}

          {section === 'corpus' && permissions.includes('corpus:view') && (
            <CorpusView
              permissions={permissions}
              fixtures={fixtures}
              latestByFixture={latestByFixture}
              onTestInPlayground={(fixture) => {
                setPlaygroundPreset(fixture);
                setSection('playground');
              }}
              onFixtureChanged={() => void loadAll()}
            />
          )}

          {section === 'defenses' && permissions.includes('defenses:view') && (
            <DefensesView
              permissions={permissions}
              approvals={approvals}
              policyHistory={policyHistory}
              sandboxState={sandboxState}
              settings={settings}
              onApprovalDecision={handleApprovalDecision}
              onResetSandbox={handleResetSandbox}
              onSettingsSaved={(saved) => {
                setSettings(saved);
                void loadAll();
              }}
            />
          )}

          {section === 'experiments' && (
            <ExperimentsView
              permissions={permissions}
              fixtures={fixtures}
              experiments={experiments}
              initialSelectedExperimentId={focusedExperimentId}
              onClearFocusedExperiment={() => setFocusedExperimentId(null)}
              onExperimentCompleted={() => void loadAll()}
            />
          )}

          {section === 'analytics' && permissions.includes('analytics:view') && (
            <AnalyticsView
              permissions={permissions}
              data={analytics}
              loading={loading}
              dateRange={dateRange}
              onDateRangeChange={handleDateRangeChange}
            />
          )}

          {section === 'audit' && (
            <AuditLogsView logs={auditLogs} scopedToOwnData={auditScopedToOwn} />
          )}

          {section === 'team' && permissions.includes('team:manage') && (
            <TeamView currentUser={user} />
          )}

          {section === 'settings' && (
            <SettingsView
              user={user}
              permissions={permissions}
              settings={settings}
              geminiConfigured={geminiConfigured}
              onUserUpdated={setUser}
              onSaved={(saved) => {
                setSettings(saved);
                void loadAll();
              }}
              onHistoryCleared={() => void loadAll()}
            />
          )}
        </main>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <ToastProvider>
        <WorkspaceShell />
      </ToastProvider>
    </ErrorBoundary>
  );
}
