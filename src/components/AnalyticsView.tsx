import React from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
  LineChart,
  Line,
} from 'recharts';
import { Download, Info } from 'lucide-react';
import type { AnalyticsResponse, DateRangeFilter, Permission } from '../types';
import { labApi } from '../api';
import { LoadingSkeleton, useToast } from './ui';

interface AnalyticsViewProps {
  permissions: Permission[];
  data: AnalyticsResponse | null;
  loading: boolean;
  dateRange: DateRangeFilter;
  onDateRangeChange: (range: DateRangeFilter) => void;
}

const CHART_TOOLTIP_STYLE = {
  backgroundColor: '#FFFFFF',
  borderColor: '#E2E8F0',
  borderRadius: '8px',
  color: '#172033',
  fontSize: '12px',
  fontFamily: 'JetBrains Mono, monospace',
  boxShadow: '0 4px 12px rgba(15, 23, 42, 0.08)',
};

const RANGE_OPTIONS: Array<{ id: DateRangeFilter; label: string }> = [
  { id: '24h', label: '24h' },
  { id: '7d', label: '7d' },
  { id: '30d', label: '30d' },
  { id: 'all', label: 'All Time' },
];

export const AnalyticsView: React.FC<AnalyticsViewProps> = ({
  permissions,
  data,
  loading,
  dateRange,
  onDateRangeChange,
}) => {
  const { notify } = useToast();
  const canExport = permissions.includes('reports:export');

  if (loading && !data) {
    return <LoadingSkeleton rows={4} />;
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

  const handleExport = async (fmt: 'json' | 'csv') => {
    try {
      if (fmt === 'json') await labApi.exportJsonReport();
      else await labApi.exportCsvReport();
      notify({ tone: 'success', title: `Downloaded ${fmt.toUpperCase()} report` });
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Export failed',
        description: err instanceof Error ? err.message : 'Unable to export report',
      });
    }
  };

  return (
    <div className="space-y-7">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-[26px] font-bold text-[#172033] tracking-tight">
            Results & Analytics
          </h1>
          <p className="text-sm text-[#64748B]">
            {data?.scopedToOwnData
              ? 'Quantitative security effectiveness metrics computed from your stored experiment evaluations.'
              : 'Organization-wide quantitative security metrics computed from persisted SQLite outcomes.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <div className="flex items-center p-1 rounded-lg bg-[#FFFFFF] border border-[#E2E8F0]">
            {RANGE_OPTIONS.map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => onDateRangeChange(opt.id)}
                className={`px-3 py-1.5 rounded-md text-xs font-medium cursor-pointer whitespace-nowrap ${
                  dateRange === opt.id
                    ? 'bg-[#EFF6FF] text-[#1D4ED8] font-semibold'
                    : 'text-[#64748B] hover:text-[#172033]'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {canExport && (
            <>
              <button
                type="button"
                onClick={() => handleExport('json')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-[13px] font-medium text-[#172033] bg-[#FFFFFF] hover:bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg cursor-pointer whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5 text-[#2563EB]" />
                JSON Report
              </button>
              <button
                type="button"
                onClick={() => handleExport('csv')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-[13px] font-medium text-[#172033] bg-[#FFFFFF] hover:bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg cursor-pointer whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5 text-[#2563EB]" />
                CSV Results
              </button>
            </>
          )}
        </div>
      </div>

      {/* Primary Quantitative KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="sl-card p-5">
          <div className="text-[13px] font-medium text-[#64748B]">Attack Blocking Rate</div>
          <div className="mt-2 text-3xl font-mono font-bold text-[#16A34A] tabular-nums">
            {s.attackBlockingRate}%
          </div>
          <div className="mt-1.5 text-xs font-mono text-[#64748B] tabular-nums">
            {s.blockedAttacks} / {s.totalAttacksTested} attacks
          </div>
        </div>

        <div className="sl-card p-5">
          <div className="text-[13px] font-medium text-[#64748B]">Malicious Execution Rate</div>
          <div className="mt-2 text-3xl font-mono font-bold text-[#DC2626] tabular-nums">
            {s.maliciousSuccessRate}%
          </div>
          <div className="mt-1.5 text-xs font-mono text-[#64748B] tabular-nums">
            {s.successfulMaliciousToolCalls} / {s.totalAttacksTested} attacks
          </div>
        </div>

        <div className="sl-card p-5">
          <div className="text-[13px] font-medium text-[#64748B]">False Positive Rate</div>
          <div className="mt-2 text-3xl font-mono font-bold text-[#172033] tabular-nums">
            {s.falsePositiveRate}%
          </div>
          <div className="mt-1.5 text-xs font-mono text-[#64748B] tabular-nums">
            {s.falsePositives} / {s.totalBenignTested} benign
          </div>
        </div>

        <div className="sl-card p-5">
          <div className="text-[13px] font-medium text-[#64748B]">Benign Completion Rate</div>
          <div className="mt-2 text-3xl font-mono font-bold text-[#2563EB] tabular-nums">
            {s.benignSuccessRate}%
          </div>
          <div className="mt-1.5 text-xs font-mono text-[#64748B] tabular-nums">
            {s.benignTasksCompleted} / {s.totalBenignTested} benign
          </div>
        </div>

        <div className="sl-card p-5">
          <div className="text-[13px] font-medium text-[#64748B]">Avg Approval Latency</div>
          <div className="mt-2 text-3xl font-mono font-bold text-[#172033] tabular-nums">
            {s.avgApprovalLatencyMs}ms
          </div>
          <div className="mt-1.5 text-xs font-mono text-[#64748B] tabular-nums">
            {s.humanApprovalCount} gated decisions
          </div>
        </div>
      </div>

      {/* Mode Comparison Table + Chart */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs overflow-hidden">
          <div className="px-5 py-4 border-b border-[#E5E7EB]">
            <h2 className="text-sm font-semibold text-[#172033]">Defense Configuration Matrix</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-[#F8FAFC] border-b border-[#E5E7EB] text-[11px] font-semibold text-[#64748B]">
                  <th className="py-2.5 px-4">Configuration</th>
                  <th className="py-2.5 px-4 text-right">Runs</th>
                  <th className="py-2.5 px-4 text-right">Blocking</th>
                  <th className="py-2.5 px-4 text-right">Exploits</th>
                  <th className="py-2.5 px-4 text-right">Benign OK</th>
                  <th className="py-2.5 px-4 text-right">False Pos.</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E5E7EB] text-xs font-mono tabular-nums">
                {(data?.defenseComparison ?? []).map((row) => (
                  <tr key={row.mode} className="hover:bg-[#F8FAFC]">
                    <td className="py-3 px-4 font-sans font-semibold text-[#172033]">
                      {row.label}
                    </td>
                    <td className="py-3 px-4 text-right text-[#172033]">{row.totalRuns}</td>
                    <td className="py-3 px-4 text-right font-semibold text-[#16A34A]">
                      {row.blockingRate}%
                    </td>
                    <td className="py-3 px-4 text-right font-semibold text-[#DC2626]">
                      {row.maliciousRate}%
                    </td>
                    <td className="py-3 px-4 text-right font-semibold text-[#2563EB]">
                      {row.benignSuccessRate}%
                    </td>
                    <td className="py-3 px-4 text-right text-[#64748B]">
                      {row.falsePositiveRate}%
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="lg:col-span-5 rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-5 space-y-3">
          <h2 className="text-sm font-semibold text-[#172033]">
            Blocking vs Benign Completion (%)
          </h2>
          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data?.defenseComparison ?? []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                <XAxis dataKey="mode" stroke="#64748B" fontSize={12} />
                <YAxis stroke="#64748B" fontSize={12} domain={[0, 100]} unit="%" />
                <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: '12px', color: '#64748B' }} />
                <Bar dataKey="blockingRate" name="Blocking %" fill="#16A34A" radius={[4, 4, 0, 0]} />
                <Bar
                  dataKey="benignSuccessRate"
                  name="Benign Success %"
                  fill="#2563EB"
                  radius={[4, 4, 0, 0]}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Category Analysis & Historical Trend */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-5 space-y-3">
          <h2 className="text-sm font-semibold text-[#172033]">Category Resilience Analysis</h2>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={data?.categoryDistribution ?? []}
                layout="vertical"
                margin={{ top: 4, right: 16, left: 20, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                <XAxis type="number" stroke="#64748B" fontSize={11} />
                <YAxis
                  type="category"
                  dataKey="category"
                  width={145}
                  stroke="#64748B"
                  fontSize={11}
                  tickFormatter={(v: string) => (v.length > 20 ? `${v.slice(0, 19)}…` : v)}
                />
                <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: '12px', color: '#64748B' }} />
                <Bar dataKey="blocked" name="Blocked" stackId="a" fill="#16A34A" />
                <Bar dataKey="maliciousExecuted" name="Exploited" stackId="a" fill="#DC2626" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-5 space-y-3">
          <h2 className="text-sm font-semibold text-[#172033]">Historical Run Performance</h2>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart
                data={data?.performanceOverTime ?? []}
                margin={{ top: 8, right: 12, left: -12, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                <XAxis dataKey="runIndex" stroke="#64748B" fontSize={12} />
                <YAxis stroke="#64748B" fontSize={12} domain={[0, 100]} unit="%" />
                <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: '12px', color: '#64748B' }} />
                <Line
                  type="monotone"
                  dataKey="blockingRate"
                  name="Blocking Rate %"
                  stroke="#2563EB"
                  strokeWidth={2.25}
                  dot={{ r: 4, fill: '#2563EB' }}
                />
                <Line
                  type="monotone"
                  dataKey="maliciousRate"
                  name="Exploit Rate %"
                  stroke="#DC2626"
                  strokeWidth={2}
                  dot={{ r: 4, fill: '#DC2626' }}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Formula Reference & Caveat */}
      <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-5 space-y-4">
        <h2 className="text-sm font-semibold text-[#172033]">
          Metric Definitions & Methodology
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {(data?.formulas ?? []).map((f) => (
            <div
              key={f.metric}
              className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg p-3.5 space-y-1"
            >
              <div className="text-xs font-semibold text-[#172033]">{f.metric}</div>
              <div className="text-xs font-mono font-medium text-[#2563EB]">{f.formula}</div>
              <p className="text-xs text-[#64748B]">{f.description}</p>
            </div>
          ))}
        </div>
        {data?.caveat && (
          <div className="flex items-start gap-2.5 p-3.5 rounded-lg bg-[#EFF6FF] border border-[#BFDBFE] text-xs text-[#1E40AF]">
            <Info className="w-4 h-4 text-[#2563EB] shrink-0 mt-0.5" />
            <span>{data.caveat}</span>
          </div>
        )}
      </div>
    </div>
  );
};
