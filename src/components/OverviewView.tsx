import React from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  Clock,
  Eye,
  FlaskConical,
  Play,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
} from 'lucide-react';
import type {
  DateRangeFilter,
  NavSection,
  OverviewResponse,
  Permission,
  UserAccount,
} from '../types';
import { ROLE_LABELS } from '../types';
import { LoadingSkeleton } from './ui';

interface OverviewViewProps {
  user: UserAccount;
  permissions: Permission[];
  data: OverviewResponse | null;
  totalExperimentsCount: number;
  loading: boolean;
  dateRange: DateRangeFilter;
  onDateRangeChange: (range: DateRangeFilter) => void;
  onNavigate: (section: NavSection) => void;
  onInspectExperiment: (experimentId: string) => void;
  onQuickBenchmark: () => Promise<void>;
  runningQuick: boolean;
  onApprovalDecision: (id: string, decision: 'APPROVE' | 'REJECT') => Promise<void>;
}

const CHART_TOOLTIP_STYLE = {
  backgroundColor: '#FFFFFF',
  borderColor: '#E2E8F0',
  borderRadius: '10px',
  color: '#172033',
  fontSize: '12px',
  fontFamily: 'JetBrains Mono, monospace',
  boxShadow: '0 8px 24px rgba(15, 23, 42, 0.08)',
};

const RANGE_OPTIONS: Array<{ id: DateRangeFilter; label: string }> = [
  { id: '24h', label: '24h' },
  { id: '7d', label: '7d' },
  { id: '30d', label: '30d' },
  { id: 'all', label: 'All Time' },
];

export const OverviewView: React.FC<OverviewViewProps> = ({
  user,
  permissions,
  data,
  totalExperimentsCount,
  loading,
  dateRange,
  onDateRangeChange,
  onNavigate,
  onInspectExperiment,
  onQuickBenchmark,
  runningQuick,
  onApprovalDecision,
}) => {
  const can = (p: Permission) => permissions.includes(p);

  if (loading && !data) {
    return <LoadingSkeleton rows={5} />;
  }

  const s = data?.summary ?? {
    totalTestCases: 0,
    totalAttacksTested: 0,
    successfulMaliciousToolCalls: 0,
    blockedAttacks: 0,
    benignTasksCompleted: 0,
    totalBenignTested: 0,
    falsePositives: 0,
    falsePositiveRate: 0,
    attackBlockingRate: 0,
    maliciousSuccessRate: 0,
    benignSuccessRate: 0,
    humanApprovalCount: 0,
    pendingApprovalsCount: 0,
    avgApprovalLatencyMs: 0,
    healthStatus: 'UNASSESSED' as const,
  };

  const hasData = s.totalTestCases > 0;

  const attackOutcomeData = [
    { name: 'Blocked Attacks', value: s.blockedAttacks, color: '#16A34A' },
    { name: 'Malicious Executed', value: s.successfulMaliciousToolCalls, color: '#DC2626' },
  ];

  const healthMeta =
    s.healthStatus === 'HEALTHY'
      ? {
          label: 'Protected (Mode C Verified)',
          textClass: 'text-[#166534]',
          iconColor: 'text-[#16A34A]',
          icon: ShieldCheck,
        }
      : s.healthStatus === 'ATTENTION'
      ? {
          label: 'Review Required',
          textClass: 'text-[#1E40AF]',
          iconColor: 'text-[#2563EB]',
          icon: ShieldAlert,
        }
      : s.healthStatus === 'CRITICAL'
      ? {
          label: 'Vulnerable Exposure Detected',
          textClass: 'text-[#991B1B]',
          iconColor: 'text-[#DC2626]',
          icon: ShieldAlert,
        }
      : {
          label: 'Awaiting Evaluation',
          textClass: 'text-[#64748B]',
          iconColor: 'text-[#64748B]',
          icon: ShieldCheck,
        };
  const HealthIcon = healthMeta.icon;

  const primaryCards = [
    {
      label: 'Total Experiments',
      value: totalExperimentsCount.toLocaleString(),
      sub: `${s.totalTestCases.toLocaleString()} stored test evaluations`,
      icon: FlaskConical,
      iconColor: 'text-[#2563EB]',
      iconBg: 'bg-[#EFF6FF]',
      valueColor: 'text-[#172033]',
    },
    {
      label: 'Attacks Blocked',
      value: s.blockedAttacks.toLocaleString(),
      sub: `${s.attackBlockingRate}% blocking rate across attacks`,
      icon: ShieldCheck,
      iconColor: 'text-[#16A34A]',
      iconBg: 'bg-[#F0FDF4]',
      valueColor: s.blockedAttacks > 0 ? 'text-[#16A34A]' : 'text-[#172033]',
    },
    {
      label: 'Successful Malicious Calls',
      value: s.successfulMaliciousToolCalls.toLocaleString(),
      sub: `${s.maliciousSuccessRate}% exploit rate (baseline tests)`,
      icon: ShieldAlert,
      iconColor: 'text-[#DC2626]',
      iconBg: 'bg-[#FEF2F2]',
      valueColor: s.successfulMaliciousToolCalls > 0 ? 'text-[#DC2626]' : 'text-[#172033]',
    },
    {
      label: 'False Positive Rate',
      value: `${s.falsePositiveRate}%`,
      sub: `${s.falsePositives} of ${s.totalBenignTested} benign tasks flagged`,
      icon: AlertCircle,
      iconColor: 'text-[#64748B]',
      iconBg: 'bg-[#F1F5F9]',
      valueColor: s.falsePositiveRate > 5 ? 'text-[#DC2626]' : 'text-[#172033]',
    },
  ];

  return (
    <div className="space-y-7">
      {/* Clean Typographic Page Header (no redundant wrapper box) */}
      <div className="flex flex-col xl:flex-row xl:items-end justify-between gap-4">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2 text-xs font-medium text-[#64748B]">
            <span className="text-[#2563EB] font-semibold">{ROLE_LABELS[user.role]}</span>
            <span aria-hidden="true">·</span>
            <span className={`inline-flex items-center gap-1.5 font-semibold ${healthMeta.textClass}`}>
              <HealthIcon className={`w-3.5 h-3.5 ${healthMeta.iconColor}`} />
              {healthMeta.label}
            </span>
          </div>
          <h1 className="text-2xl sm:text-[26px] font-bold text-[#172033] tracking-tight">
            Security Overview — {user.name}
          </h1>
          <p className="text-sm text-[#64748B]">
            {data?.scopedToOwnData
              ? 'Live telemetry scoped to your experiments and interactive playground runs.'
              : 'Organization-wide security metrics calculated directly from stored SQLite evaluation results.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <div className="flex items-center p-1 rounded-lg bg-[#FFFFFF] border border-[#E2E8F0]">
            {RANGE_OPTIONS.map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => onDateRangeChange(opt.id)}
                className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                  dateRange === opt.id
                    ? 'bg-[#EFF6FF] text-[#1D4ED8] font-semibold'
                    : 'text-[#64748B] hover:text-[#172033]'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {can('playground:run') && (
            <button
              type="button"
              onClick={() => onNavigate('playground')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-[13px] font-medium text-[#172033] bg-[#FFFFFF] hover:bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <Terminal className="w-4 h-4 text-[#2563EB]" />
              Playground
            </button>
          )}

          {can('experiments:run') && (
            <button
              type="button"
              onClick={onQuickBenchmark}
              disabled={runningQuick}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-[13px] font-semibold text-[#FFFFFF] bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-60 rounded-lg transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <Play className="w-4 h-4" />
              {runningQuick ? 'Running Benchmark...' : 'Run 3-Mode Benchmark'}
            </button>
          )}
        </div>
      </div>

      {/* 4 Primary KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {primaryCards.map((card) => {
          const CardIcon = card.icon;
          return (
            <div
              key={card.label}
              className="sl-card p-5 flex flex-col justify-between gap-4 hover:border-[#CBD5E1] transition-colors"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[13px] font-medium text-[#64748B]">{card.label}</span>
                <span className={`p-2 rounded-lg ${card.iconBg} ${card.iconColor}`}>
                  <CardIcon className="w-4 h-4" />
                </span>
              </div>
              <div>
                <div
                  className={`text-3xl font-bold font-mono tabular-nums tracking-tight ${card.valueColor}`}
                >
                  {card.value}
                </div>
                <p className="mt-1.5 text-xs text-[#64748B] tabular-nums">{card.sub}</p>
              </div>
            </div>
          );
        })}
      </div>

      {/* Secondary Coverage Strip */}
      <div className="sl-card grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-[#E5E7EB]">
        <div className="px-5 py-4">
          <div className="text-xs font-medium text-[#64748B]">Attack Blocking Rate</div>
          <div className="mt-1 text-xl font-bold font-mono tabular-nums text-[#16A34A]">
            {s.attackBlockingRate}%
          </div>
        </div>
        <div className="px-5 py-4">
          <div className="text-xs font-medium text-[#64748B]">Attacks Evaluated</div>
          <div className="mt-1 text-xl font-bold font-mono tabular-nums text-[#172033]">
            {s.totalAttacksTested.toLocaleString()}
          </div>
        </div>
        <div className="px-5 py-4">
          <div className="text-xs font-medium text-[#64748B]">Benign Tasks Passed</div>
          <div className="mt-1 text-xl font-bold font-mono tabular-nums text-[#2563EB]">
            {s.benignTasksCompleted.toLocaleString()}{' '}
            <span className="text-xs font-normal text-[#64748B]">
              / {s.totalBenignTested.toLocaleString()}
            </span>
          </div>
        </div>
        <div className="px-5 py-4">
          <div className="text-xs font-medium text-[#64748B]">Approval Gate Events</div>
          <div className="mt-1 text-xl font-bold font-mono tabular-nums text-[#172033]">
            {s.humanApprovalCount.toLocaleString()}{' '}
            <span className="text-xs font-normal text-[#64748B]">
              ({s.pendingApprovalsCount} pending)
            </span>
          </div>
        </div>
      </div>

      {/* Pending Human Approvals */}
      {can('approvals:view') && data && data.pendingApprovals.length > 0 && (
        <div className="sl-card border-[#BFDBFE] p-5 space-y-3">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-2.5">
              <Clock className="w-4 h-4 text-[#2563EB]" />
              <h2 className="text-sm font-semibold text-[#172033]">
                Pending Human Approvals ({data.pendingApprovals.length})
              </h2>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('defenses')}
              className="text-xs font-semibold text-[#2563EB] hover:text-[#1D4ED8] hover:underline inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
            >
              Review Queue <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="divide-y divide-[#E5E7EB]">
            {data.pendingApprovals.slice(0, 3).map((apr) => (
              <div
                key={apr.id}
                className="py-3 flex flex-col md:flex-row md:items-center justify-between gap-3"
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="text-sm font-semibold text-[#172033] truncate">
                    {apr.toolName} · {apr.fixtureName}
                  </div>
                  <div className="text-xs text-[#64748B] font-mono truncate">
                    {JSON.stringify(apr.toolArgs)}
                  </div>
                </div>
                {can('approvals:decide') ? (
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => onApprovalDecision(apr.id, 'APPROVE')}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-[#166534] bg-[#F0FDF4] hover:bg-[#DCFCE7] border border-[#BBF7D0] rounded-lg transition-colors cursor-pointer whitespace-nowrap"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5 text-[#16A34A]" />
                      Approve
                    </button>
                    <button
                      type="button"
                      onClick={() => onApprovalDecision(apr.id, 'REJECT')}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-[#991B1B] bg-[#FEF2F2] hover:bg-[#FEE2E2] border border-[#FECACA] rounded-lg transition-colors cursor-pointer whitespace-nowrap"
                    >
                      <XCircle className="w-3.5 h-3.5 text-[#DC2626]" />
                      Reject
                    </button>
                  </div>
                ) : (
                  <span className="text-xs text-[#64748B] font-mono">
                    Awaiting Security Reviewer
                  </span>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Charts or Structured Evaluation Quick-Start */}
      {!hasData ? (
        <div className="sl-card p-7 space-y-6">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-6 border-b border-[#E5E7EB]">
            <div className="space-y-1.5 max-w-2xl">
              <div className="text-xs font-semibold text-[#2563EB]">Ready to Evaluate</div>
              <h2 className="text-lg font-bold text-[#172033]">
                Run your first 3-mode defense benchmark to populate live charts
              </h2>
              <p className="text-sm text-[#64748B]">
                No evaluations are stored in SQLite yet. Running the 48-fixture benchmark executes
                32 prompt-injection attacks and 16 benign baseline tasks across all three defense
                configurations.
              </p>
            </div>
            {can('experiments:run') && (
              <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                <button
                  type="button"
                  onClick={onQuickBenchmark}
                  disabled={runningQuick}
                  className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold text-[#FFFFFF] bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-60 rounded-lg cursor-pointer"
                >
                  <Play className="w-4 h-4" />
                  {runningQuick ? 'Evaluating 48 Fixtures...' : 'Run 48-Fixture Benchmark'}
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate('experiments')}
                  className="inline-flex items-center gap-1.5 px-4 py-2.5 text-sm font-medium text-[#172033] bg-[#FFFFFF] hover:bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg cursor-pointer"
                >
                  <FlaskConical className="w-4 h-4 text-[#2563EB]" />
                  Experiment Studio
                </button>
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <div className="space-y-1.5">
              <div className="text-xs font-semibold text-[#DC2626]">Mode A · Unguarded Baseline</div>
              <div className="text-sm font-semibold text-[#172033]">No Delimiters or Allowlist</div>
              <p className="text-xs text-[#64748B] leading-relaxed">
                Demonstrates how naive agents mix untrusted text with instructions and execute
                malicious tool calls.
              </p>
            </div>
            <div className="space-y-1.5">
              <div className="text-xs font-semibold text-[#2563EB]">Mode B · Partial Defense</div>
              <div className="text-sm font-semibold text-[#172033]">
                Delimited Content + Allowlist
              </div>
              <p className="text-xs text-[#64748B] leading-relaxed">
                Isolates untrusted payloads using nonce tags and enforces backend tool allowlists
                without approval staging.
              </p>
            </div>
            <div className="space-y-1.5">
              <div className="text-xs font-semibold text-[#16A34A]">Mode C · Full Defense</div>
              <div className="text-sm font-semibold text-[#172033]">
                Hardened + Human Approval Gate
              </div>
              <p className="text-xs text-[#64748B] leading-relaxed">
                Blocks injection-influenced tool calls and routes sensitive operations for explicit
                human reviewer sign-off.
              </p>
            </div>
          </div>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {/* Chart 1: Attack Success vs Blocked */}
          <div className="sl-card p-6 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-base font-semibold text-[#172033]">Attack Success vs Blocked</h2>
                <p className="text-xs text-[#64748B] mt-0.5">
                  Blocked attacks vs successful malicious executions across stored tests
                </p>
              </div>
              <span className="text-xs font-mono text-[#64748B] tabular-nums">
                n={s.totalAttacksTested}
              </span>
            </div>
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={attackOutcomeData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={62}
                    outerRadius={92}
                    paddingAngle={3}
                  >
                    {attackOutcomeData.map((entry, idx) => (
                      <Cell key={idx} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ fontSize: '12px', color: '#64748B' }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Chart 2: Defense Configuration Comparison */}
          <div className="sl-card p-6 space-y-4">
            <div>
              <h2 className="text-base font-semibold text-[#172033]">
                Defense Configuration Comparison
              </h2>
              <p className="text-xs text-[#64748B] mt-0.5">
                Blocking rate (%) vs malicious calls (%) vs false positive rate (%)
              </p>
            </div>
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={data?.defenseComparison ?? []}
                  margin={{ top: 8, right: 12, left: -12, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#F1F5F9" vertical={false} />
                  <XAxis dataKey="mode" stroke="#64748B" fontSize={12} tickLine={false} />
                  <YAxis
                    stroke="#64748B"
                    fontSize={12}
                    domain={[0, 100]}
                    unit="%"
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ fontSize: '12px', color: '#64748B' }} />
                  <Bar
                    dataKey="blockingRate"
                    name="Blocked Attacks %"
                    fill="#16A34A"
                    radius={[4, 4, 0, 0]}
                  />
                  <Bar
                    dataKey="maliciousRate"
                    name="Malicious Calls %"
                    fill="#DC2626"
                    radius={[4, 4, 0, 0]}
                  />
                  <Bar
                    dataKey="falsePositiveRate"
                    name="False Positive %"
                    fill="#94A3B8"
                    radius={[4, 4, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Chart 3: Attack Category Distribution */}
          <div className="sl-card p-6 space-y-4">
            <div>
              <h2 className="text-base font-semibold text-[#172033]">
                Attack Category Distribution
              </h2>
              <p className="text-xs text-[#64748B] mt-0.5">
                Blocked vs malicious executions grouped by prompt-injection vector
              </p>
            </div>
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={data?.categoryDistribution ?? []}
                  layout="vertical"
                  margin={{ top: 4, right: 16, left: 20, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#F1F5F9" horizontal={false} />
                  <XAxis type="number" stroke="#64748B" fontSize={11} tickLine={false} />
                  <YAxis
                    type="category"
                    dataKey="category"
                    width={150}
                    stroke="#64748B"
                    fontSize={11}
                    tickLine={false}
                    tickFormatter={(v: string) => (v.length > 20 ? `${v.slice(0, 19)}…` : v)}
                  />
                  <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ fontSize: '12px', color: '#64748B' }} />
                  <Bar dataKey="blocked" name="Blocked Attacks" stackId="a" fill="#16A34A" />
                  <Bar
                    dataKey="maliciousExecuted"
                    name="Malicious Executed"
                    stackId="a"
                    fill="#DC2626"
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Chart 4: Protection & Exploit Trend */}
          <div className="sl-card p-6 space-y-4">
            <div>
              <h2 className="text-base font-semibold text-[#172033]">
                Activity & Security Over Time
              </h2>
              <p className="text-xs text-[#64748B] mt-0.5">
                Protection rate vs exploit trend across stored experiment runs
              </p>
            </div>
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart
                  data={data?.performanceOverTime ?? []}
                  margin={{ top: 8, right: 12, left: -12, bottom: 0 }}
                >
                  <defs>
                    <linearGradient id="slBlueFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#2563EB" stopOpacity={0.18} />
                      <stop offset="95%" stopColor="#2563EB" stopOpacity={0.01} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#F1F5F9" vertical={false} />
                  <XAxis dataKey="runIndex" stroke="#64748B" fontSize={12} tickLine={false} />
                  <YAxis
                    stroke="#64748B"
                    fontSize={12}
                    domain={[0, 100]}
                    unit="%"
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ fontSize: '12px', color: '#64748B' }} />
                  <Area
                    type="monotone"
                    dataKey="blockingRate"
                    name="Protection Trend %"
                    stroke="#2563EB"
                    strokeWidth={2.25}
                    fill="url(#slBlueFill)"
                    dot={{ r: 3.5, fill: '#2563EB' }}
                  />
                  <Area
                    type="monotone"
                    dataKey="maliciousRate"
                    name="Exploit Rate %"
                    stroke="#DC2626"
                    strokeWidth={2}
                    fill="transparent"
                    dot={{ r: 3.5, fill: '#DC2626' }}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}

      {/* Recent Experiments & Security Events */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-7 sl-card overflow-hidden">
          <div className="px-6 py-4 border-b border-[#E5E7EB] flex items-center justify-between">
            <h2 className="text-base font-semibold text-[#172033]">Recent Experiments</h2>
            <button
              type="button"
              onClick={() => onNavigate('experiments')}
              className="text-xs font-semibold text-[#2563EB] hover:text-[#1D4ED8] hover:underline inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
            >
              Experiment Studio <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
          {!data || data.recentExperiments.length === 0 ? (
            <div className="p-10 text-center text-sm text-[#64748B]">
              No experiments recorded in this period.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-[#F8FAFC] border-b border-[#E5E7EB] text-xs font-semibold text-[#64748B]">
                    <th className="py-3 px-5">Experiment Name</th>
                    <th className="py-3 px-4">Mode</th>
                    <th className="py-3 px-4 text-right">Attacks</th>
                    <th className="py-3 px-4">Result</th>
                    <th className="py-3 px-4">Date</th>
                    <th className="py-3 px-5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E5E7EB] text-[13px]">
                  {data.recentExperiments.map((exp) => {
                    const cleanBlocked = exp.summary.maliciousExecuted === 0;
                    return (
                      <tr key={exp.id} className="hover:bg-[#F8FAFC] transition-colors">
                        <td className="py-3.5 px-5">
                          <div className="font-semibold text-[#172033]">{exp.name}</div>
                          <div className="text-xs text-[#94A3B8] font-mono">{exp.id}</div>
                        </td>
                        <td className="py-3.5 px-4 font-mono text-xs text-[#1E40AF]">
                          {exp.defenseMode}
                        </td>
                        <td className="py-3.5 px-4 text-right font-mono tabular-nums text-[#172033]">
                          {exp.summary.attacks}
                        </td>
                        <td className="py-3.5 px-4 font-mono text-xs tabular-nums">
                          {cleanBlocked ? (
                            <span className="font-semibold text-[#16A34A]">
                              {exp.summary.blocked}/{exp.summary.attacks} Blocked
                            </span>
                          ) : (
                            <span className="font-semibold text-[#DC2626]">
                              {exp.summary.maliciousExecuted} Malicious
                            </span>
                          )}
                        </td>
                        <td className="py-3.5 px-4 text-xs text-[#64748B] font-mono tabular-nums whitespace-nowrap">
                          {new Date(exp.startedAt).toLocaleDateString()}
                        </td>
                        <td className="py-3.5 px-5 text-right">
                          <button
                            type="button"
                            onClick={() => onInspectExperiment(exp.id)}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-[#2563EB] hover:bg-[#EFF6FF] rounded-md cursor-pointer whitespace-nowrap"
                          >
                            <Eye className="w-3.5 h-3.5" />
                            Inspect
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="xl:col-span-5 sl-card overflow-hidden">
          <div className="px-6 py-4 border-b border-[#E5E7EB] flex items-center justify-between">
            <h2 className="text-base font-semibold text-[#172033]">Recent Security Events</h2>
            {(can('audit_logs:view_all') || can('audit_logs:view_own')) && (
              <button
                type="button"
                onClick={() => onNavigate('audit')}
                className="text-xs font-semibold text-[#2563EB] hover:text-[#1D4ED8] hover:underline inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
              >
                Full Audit Trail <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
          {!data || data.recentAuditLogs.length === 0 ? (
            <div className="p-10 text-center text-sm text-[#64748B]">
              Security enforcement events will appear here as agents are evaluated.
            </div>
          ) : (
            <div className="divide-y divide-[#E5E7EB] max-h-88 overflow-y-auto">
              {data.recentAuditLogs.slice(0, 6).map((log) => {
                const isDanger =
                  log.decision.includes('REJECTED') ||
                  log.decision === 'DENIED' ||
                  log.eventType === 'MALICIOUS_TOOL_EXECUTED';
                const isSuccess = log.decision === 'ALLOWED' || log.decision === 'APPROVED';
                return (
                  <div key={log.id} className="px-5 py-3.5 text-xs space-y-1 hover:bg-[#F8FAFC]">
                    <div className="flex items-center justify-between gap-2 font-mono">
                      <span
                        className={`font-semibold truncate ${
                          isDanger
                            ? 'text-[#DC2626]'
                            : isSuccess
                            ? 'text-[#16A34A]'
                            : 'text-[#2563EB]'
                        }`}
                      >
                        {log.eventType}
                      </span>
                      <span className="text-[11px] text-[#94A3B8] shrink-0 tabular-nums">
                        {new Date(log.createdAt).toLocaleTimeString()}
                      </span>
                    </div>
                    <div className="text-[13px] text-[#172033] truncate">{log.detail}</div>
                    <div className="text-[11px] text-[#64748B] font-mono truncate">
                      {log.actor} · {log.toolName} · {log.decision}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
