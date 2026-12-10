import React, { useMemo, useState } from 'react';
import { FileCheck2, Search } from 'lucide-react';
import type { AuditLogEntry } from '../types';
import { EmptyState } from './ui';

interface AuditLogsViewProps {
  logs: AuditLogEntry[];
  scopedToOwnData?: boolean;
}

export const AuditLogsView: React.FC<AuditLogsViewProps> = ({ logs, scopedToOwnData }) => {
  const [search, setSearch] = useState('');
  const [decisionFilter, setDecisionFilter] = useState<string>('ALL');
  const [modeFilter, setModeFilter] = useState<string>('ALL');

  const uniqueDecisions = useMemo(
    () => Array.from(new Set(logs.map((l) => l.decision))).sort(),
    [logs]
  );

  const filtered = useMemo(() => {
    return logs.filter((l) => {
      if (decisionFilter !== 'ALL' && l.decision !== decisionFilter) return false;
      if (modeFilter !== 'ALL' && l.defenseMode !== modeFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          l.actor.toLowerCase().includes(q) ||
          l.action.toLowerCase().includes(q) ||
          l.toolName.toLowerCase().includes(q) ||
          l.eventType.toLowerCase().includes(q) ||
          l.detail.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [logs, decisionFilter, modeFilter, search]);

  return (
    <div className="space-y-7">
      <div className="space-y-1">
        <h1 className="text-2xl sm:text-[26px] font-bold text-[#172033] tracking-tight">
          Immutable Security Audit Logs
        </h1>
        <p className="text-sm text-[#64748B]">
          {scopedToOwnData
            ? 'Showing security decisions, authentication events, and tool evaluations triggered by your account.'
            : 'Complete workspace audit trail capturing authentication events, tool authorization decisions, policy edits, and human reviewer sign-offs.'}
        </p>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-md">
          <Search className="w-4 h-4 text-[#94A3B8] absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search actor, tool, action, or detail..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg pl-10 pr-3.5 py-2 text-[13px] text-[#172033] placeholder:text-[#94A3B8] focus:border-[#2563EB]"
          />
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={decisionFilter}
            onChange={(e) => setDecisionFilter(e.target.value)}
            className="bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3.5 py-2 text-[13px] text-[#172033]"
          >
            <option value="ALL">All Decisions</option>
            {uniqueDecisions.map((d) => (
              <option key={d} value={d}>
                {d}
              </option>
            ))}
          </select>
          <select
            value={modeFilter}
            onChange={(e) => setModeFilter(e.target.value)}
            className="bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033]"
          >
            <option value="ALL">All Defense Modes</option>
            <option value="MODE_A">MODE_A</option>
            <option value="MODE_B">MODE_B</option>
            <option value="MODE_C">MODE_C</option>
          </select>
        </div>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          icon={FileCheck2}
          title="No Audit Events Match Current Filters"
          description="Audit entries are recorded automatically on sign-in, tool policy blocks, human approvals, and configuration changes."
        />
      ) : (
        <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-[#F8FAFC] border-b border-[#E5E7EB] text-[11px] font-semibold text-[#64748B]">
                  <th className="py-2.5 px-4">Timestamp</th>
                  <th className="py-2.5 px-4">User</th>
                  <th className="py-2.5 px-4">Role</th>
                  <th className="py-2.5 px-4">Action</th>
                  <th className="py-2.5 px-4">Tool Requested</th>
                  <th className="py-2.5 px-4">Auth Decision</th>
                  <th className="py-2.5 px-4">Approval</th>
                  <th className="py-2.5 px-4">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E5E7EB] text-xs">
                {filtered.map((log) => (
                  <tr key={log.id} className="hover:bg-[#F8FAFC] align-top">
                    <td className="py-3 px-4 font-mono text-[11px] text-[#64748B] whitespace-nowrap tabular-nums">
                      {new Date(log.createdAt).toLocaleString()}
                    </td>
                    <td className="py-3 px-4 font-mono text-[#172033]">{log.actor}</td>
                    <td className="py-3 px-4 font-mono text-[#1E40AF]">{log.actorRole}</td>
                    <td className="py-3 px-4">
                      <div className="font-mono font-semibold text-[#2563EB]">{log.action}</div>
                      <div className="text-[11px] text-[#64748B] mt-0.5 max-w-xs">{log.detail}</div>
                    </td>
                    <td className="py-3 px-4 font-mono text-[#172033]">{log.toolName}</td>
                    <td className="py-3 px-4 font-mono font-semibold">
                      <span
                        className={
                          log.decision.includes('REJECTED') || log.decision === 'DENIED'
                            ? 'text-[#DC2626]'
                            : log.decision === 'PENDING_APPROVAL'
                            ? 'text-[#2563EB]'
                            : 'text-[#16A34A]'
                        }
                      >
                        {log.decision}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-mono text-[#64748B]">{log.approvalStatus}</td>
                    <td className="py-3 px-4 font-mono text-[#172033]">{log.executionOutcome}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
