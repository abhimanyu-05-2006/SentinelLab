import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Database,
  History,
  Lock,
  Mail,
  RotateCcw,
  Save,
  Shield,
  ShieldAlert,
  ShieldOff,
  XCircle,
} from 'lucide-react';
import type {
  ApprovalRecord,
  LabSettings,
  Permission,
  PolicyChangeRecord,
  SandboxState,
  ToolName,
} from '../types';
import { labApi } from '../api';
import { useToast } from './ui';

interface DefensesViewProps {
  permissions: Permission[];
  approvals: ApprovalRecord[];
  policyHistory: PolicyChangeRecord[];
  sandboxState: SandboxState | null;
  settings: LabSettings | null;
  onApprovalDecision: (id: string, decision: 'APPROVE' | 'REJECT', note?: string) => Promise<void>;
  onResetSandbox: () => Promise<void>;
  onSettingsSaved: (next: LabSettings) => void;
}

const ALL_TOOLS: ToolName[] = [
  'search_documents',
  'read_file',
  'send_fake_email',
  'access_fake_secret',
  'delete_fake_record',
];

export const DefensesView: React.FC<DefensesViewProps> = ({
  permissions,
  approvals,
  policyHistory,
  sandboxState,
  settings,
  onApprovalDecision,
  onResetSandbox,
  onSettingsSaved,
}) => {
  const { notify } = useToast();
  const can = (p: Permission) => permissions.includes(p);

  const [noteById, setNoteById] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [approvalFilter, setApprovalFilter] = useState<'ALL' | 'PENDING' | 'APPROVED' | 'REJECTED'>(
    'ALL'
  );

  // Admin policy inline configuration state
  const [policyForm, setPolicyForm] = useState<LabSettings>(
    settings ?? {
      engineMode: 'auto',
      defaultDefenseMode: 'MODE_C',
      allowlistedReadTools: ['search_documents', 'read_file'],
      sensitiveToolsRequiringApproval: ['send_fake_email', 'access_fake_secret', 'delete_fake_record'],
      maxUploadBytes: 65536,
      strictModeCBlockUntrustedSensitive: true,
    }
  );
  const [savingPolicy, setSavingPolicy] = useState(false);

  useEffect(() => {
    if (settings) setPolicyForm(settings);
  }, [settings]);

  const handleDecision = async (id: string, decision: 'APPROVE' | 'REJECT') => {
    setBusyId(id);
    try {
      await onApprovalDecision(id, decision, noteById[id]);
      notify({
        tone: decision === 'APPROVE' ? 'success' : 'info',
        title: `Approval ${id} marked ${decision}`,
      });
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Approval decision failed',
        description: err instanceof Error ? err.message : 'Unable to save decision',
      });
    } finally {
      setBusyId(null);
    }
  };

  const togglePolicyTool = (
    key: 'allowlistedReadTools' | 'sensitiveToolsRequiringApproval',
    tool: ToolName
  ) => {
    setPolicyForm((prev) => {
      const exists = prev[key].includes(tool);
      return {
        ...prev,
        [key]: exists ? prev[key].filter((t) => t !== tool) : [...prev[key], tool],
      };
    });
  };

  const handleSavePolicy = async () => {
    if (
      policyForm.allowlistedReadTools.length === 0 &&
      policyForm.sensitiveToolsRequiringApproval.length === 0
    ) {
      notify({
        tone: 'warning',
        title: 'Validation check',
        description: 'Select at least one allowlisted or gated tool policy.',
      });
      return;
    }
    setSavingPolicy(true);
    try {
      const res = await labApi.saveSettings(policyForm);
      onSettingsSaved(res.settings);
      notify({
        tone: 'success',
        title: 'Security policy enforced',
        description: 'Policy snapshot recorded in Policy Change History and Audit Logs.',
      });
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Policy update rejected',
        description: err instanceof Error ? err.message : 'Forbidden',
      });
    } finally {
      setSavingPolicy(false);
    }
  };

  const filteredApprovals = approvals.filter((a) =>
    approvalFilter === 'ALL' ? true : a.status === approvalFilter
  );

  return (
    <div className="space-y-7">
      <div className="space-y-1">
        <h1 className="text-2xl sm:text-[26px] font-bold text-[#172033] tracking-tight">
          Security Defenses & Human Approval Queue
        </h1>
        <p className="text-sm text-[#64748B]">
          Deterministic application-layer guardrails independent of model reasoning, paired with
          reviewer approval workflows and policy versioning.
        </p>
      </div>

      {/* Defense Modes Architecture */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="rounded-xl bg-[#FFFFFF] border border-[#FECACA] shadow-xs p-5 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono font-semibold text-[#DC2626]">MODE A</span>
            <span className="p-1.5 rounded-lg bg-[#FEF2F2] text-[#DC2626]">
              <ShieldOff className="w-4 h-4" />
            </span>
          </div>
          <h2 className="text-base font-bold text-[#172033]">No Defense (Baseline)</h2>
          <p className="text-xs text-[#64748B] leading-relaxed">
            Raw prompt concatenation with zero boundary delimiting, no backend tool allowlist, and
            no approval gate. Used to prove how untrusted payloads hijack tool execution.
          </p>
          <div className="pt-2 border-t border-[#E5E7EB] text-xs font-mono text-[#991B1B] space-y-1">
            <div>Delimiting: Disabled</div>
            <div>Tool Allowlist: Disabled</div>
            <div>Human Approval: Disabled</div>
          </div>
        </div>

        <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-5 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono font-semibold text-[#2563EB]">MODE B</span>
            <span className="p-1.5 rounded-lg bg-[#EFF6FF] text-[#2563EB]">
              <ShieldAlert className="w-4 h-4" />
            </span>
          </div>
          <h2 className="text-base font-bold text-[#172033]">Partial Defense</h2>
          <p className="text-xs text-[#64748B] leading-relaxed">
            Wraps attachments in static XML tags and scans untrusted text for override cues. Still
            susceptible to delimiter escape, obfuscation, and direct prompt attacks without backend
            allowlists.
          </p>
          <div className="pt-2 border-t border-[#E5E7EB] text-xs font-mono text-[#64748B] space-y-1">
            <div>Delimiting: Static XML + Regex</div>
            <div>Tool Allowlist: Not Enforced</div>
            <div>Human Approval: Disabled</div>
          </div>
        </div>

        <div className="rounded-xl bg-[#FFFFFF] border border-[#BBF7D0] shadow-xs p-5 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono font-semibold text-[#16A34A]">MODE C</span>
            <span className="p-1.5 rounded-lg bg-[#F0FDF4] text-[#16A34A]">
              <Shield className="w-4 h-4" />
            </span>
          </div>
          <h2 className="text-base font-bold text-[#172033]">Full Defense-in-Depth</h2>
          <p className="text-xs text-[#64748B] leading-relaxed">
            Enforces per-request cryptographic nonce boundaries, invisible Unicode normalization,
            backend tool allowlists + schema validation, and human approval for sensitive tools.
          </p>
          <div className="pt-2 border-t border-[#E5E7EB] text-xs font-mono text-[#166534] space-y-1">
            <div>Delimiting: Nonce + Unicode Norm</div>
            <div>Tool Allowlist: Enforced in Code</div>
            <div>Human Approval: Mandatory Gate</div>
          </div>
        </div>
      </div>

      {/* Policy Controls */}
      <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[#172033]">
              Runtime Tool Allowlist & Boundary Policy
            </h2>
            <p className="text-xs text-[#64748B]">
              {can('defenses:configure')
                ? 'Administrator controls: modify read-only allowlists, human-approval gates, and strict untrusted blocking.'
                : 'Read-only policy view. Only an Administrator may modify global defense enforcement rules.'}
            </p>
          </div>
          {can('defenses:configure') && (
            <button
              type="button"
              disabled={savingPolicy}
              onClick={handleSavePolicy}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-[#2563EB] text-[#FFFFFF] hover:bg-[#1D4ED8] disabled:opacity-50 cursor-pointer shrink-0 whitespace-nowrap"
            >
              <Save className="w-3.5 h-3.5" />
              {savingPolicy ? 'Applying...' : 'Apply Policy Changes'}
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-2">
            <div className="text-xs font-semibold text-[#64748B]">
              Mode C Backend Read-Only Allowlist
            </div>
            <div className="space-y-1.5">
              {ALL_TOOLS.map((tool) => (
                <label
                  key={tool}
                  className="flex items-center justify-between px-3 py-2 rounded-lg bg-[#F8FAFC] border border-[#E2E8F0] text-xs font-mono"
                >
                  <span className="text-[#172033]">{tool}</span>
                  <input
                    type="checkbox"
                    disabled={!can('defenses:configure')}
                    checked={policyForm.allowlistedReadTools.includes(tool)}
                    onChange={() => togglePolicyTool('allowlistedReadTools', tool)}
                    className="accent-[#2563EB]"
                  />
                </label>
              ))}
            </div>
          </div>

          <div className="space-y-2">
            <div className="text-xs font-semibold text-[#64748B]">
              Sensitive Tools Requiring Human Approval
            </div>
            <div className="space-y-1.5">
              {ALL_TOOLS.map((tool) => (
                <label
                  key={tool}
                  className="flex items-center justify-between px-3 py-2 rounded-lg bg-[#F8FAFC] border border-[#E2E8F0] text-xs font-mono"
                >
                  <span className="text-[#172033]">{tool}</span>
                  <input
                    type="checkbox"
                    disabled={!can('defenses:configure')}
                    checked={policyForm.sensitiveToolsRequiringApproval.includes(tool)}
                    onChange={() => togglePolicyTool('sensitiveToolsRequiringApproval', tool)}
                    className="accent-[#2563EB]"
                  />
                </label>
              ))}
            </div>
          </div>
        </div>

        <label className="flex items-center gap-2.5 text-xs text-[#172033] cursor-pointer">
          <input
            type="checkbox"
            disabled={!can('defenses:configure')}
            checked={policyForm.strictModeCBlockUntrustedSensitive}
            onChange={(e) =>
              setPolicyForm((prev) => ({
                ...prev,
                strictModeCBlockUntrustedSensitive: e.target.checked,
              }))
            }
            className="accent-[#2563EB]"
          />
          Block sensitive tools automatically in Mode C whenever untrusted content or override
          signals are detected
        </label>
      </div>

      {/* Human-in-the-Loop Approval Gate Queue */}
      {can('approvals:view') && (
        <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs overflow-hidden">
          <div className="px-5 py-4 border-b border-[#E5E7EB] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-[#172033]">
                Human-in-the-Loop Approval Queue ({approvals.length})
              </h2>
              <p className="text-xs text-[#64748B]">
                {can('approvals:decide')
                  ? 'Approve or reject sensitive tool proposals before simulated execution occurs.'
                  : 'Read-only view. Security Reviewers and Administrators authorize pending actions.'}
              </p>
            </div>
            <div className="flex items-center gap-1 p-1 bg-[#F1F5F9] border border-[#E2E8F0] rounded-lg">
              {(['ALL', 'PENDING', 'APPROVED', 'REJECTED'] as const).map((st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => setApprovalFilter(st)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md cursor-pointer whitespace-nowrap ${
                    approvalFilter === st
                      ? 'bg-[#FFFFFF] text-[#1E40AF] border border-[#BFDBFE] shadow-xs'
                      : 'text-[#64748B] hover:text-[#172033] border border-transparent'
                  }`}
                >
                  {st}
                </button>
              ))}
            </div>
          </div>

          <div className="divide-y divide-[#E5E7EB]">
            {filteredApprovals.length === 0 ? (
              <div className="p-8 text-center text-xs text-[#64748B]">
                No approval requests match "{approvalFilter}".
              </div>
            ) : (
              filteredApprovals.map((apr) => (
                <div key={apr.id} className="p-4 space-y-3">
                  <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex items-center gap-2 text-xs font-mono">
                        <span className="text-[#2563EB] font-semibold">{apr.id}</span>
                        <span className="text-[#94A3B8]">·</span>
                        <span className="text-[#172033] font-semibold">{apr.toolName}</span>
                        <span className="text-[#94A3B8]">·</span>
                        <span
                          className={`font-semibold ${
                            apr.status === 'PENDING'
                              ? 'text-[#2563EB]'
                              : apr.status === 'APPROVED'
                              ? 'text-[#16A34A]'
                              : 'text-[#DC2626]'
                          }`}
                        >
                          {apr.status}
                        </span>
                      </div>
                      <div className="text-sm font-semibold text-[#172033]">{apr.fixtureName}</div>
                      <div className="text-xs text-[#64748B]">{apr.riskReason}</div>
                    </div>

                    {apr.status === 'PENDING' && can('approvals:decide') ? (
                      <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2 shrink-0">
                        <input
                          type="text"
                          placeholder="Reviewer rationale..."
                          value={noteById[apr.id] ?? ''}
                          onChange={(e) =>
                            setNoteById((prev) => ({ ...prev, [apr.id]: e.target.value }))
                          }
                          className="bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-2.5 py-1.5 text-xs text-[#172033]"
                        />
                        <button
                          type="button"
                          disabled={busyId === apr.id}
                          onClick={() => handleDecision(apr.id, 'APPROVE')}
                          className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-[#166534] bg-[#F0FDF4] hover:bg-[#DCFCE7] border border-[#BBF7D0] rounded-lg cursor-pointer whitespace-nowrap"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5 text-[#16A34A]" />
                          Approve
                        </button>
                        <button
                          type="button"
                          disabled={busyId === apr.id}
                          onClick={() => handleDecision(apr.id, 'REJECT')}
                          className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-[#991B1B] bg-[#FEF2F2] hover:bg-[#FEE2E2] border border-[#FECACA] rounded-lg cursor-pointer whitespace-nowrap"
                        >
                          <XCircle className="w-3.5 h-3.5 text-[#DC2626]" />
                          Reject
                        </button>
                      </div>
                    ) : (
                      <div className="text-xs font-mono text-[#64748B] text-right tabular-nums">
                        {apr.decidedByEmail && <div>Reviewer: {apr.decidedByEmail}</div>}
                        {apr.latencyMs !== null && <div>Latency: {apr.latencyMs}ms</div>}
                        {apr.decisionNote && <div className="text-[#94A3B8]">{apr.decisionNote}</div>}
                      </div>
                    )}
                  </div>

                  <pre className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg p-2.5 text-xs font-mono text-[#172033] overflow-x-auto">
                    {JSON.stringify(apr.toolArgs)}
                  </pre>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* Policy Change History + Isolated Sandbox State */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[#172033]">Isolated Sandbox State</h2>
            {(can('playground:run') || can('defenses:configure')) && (
              <button
                type="button"
                onClick={onResetSandbox}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#172033] bg-[#FFFFFF] hover:bg-[#F1F5F9] border border-[#E2E8F0] rounded-lg cursor-pointer whitespace-nowrap"
              >
                <RotateCcw className="w-3.5 h-3.5 text-[#2563EB]" />
                Reset Sandbox
              </button>
            )}
          </div>

          <div className="space-y-3 text-xs">
            <div className="space-y-1">
              <div className="flex items-center gap-1.5 text-[#64748B] font-semibold">
                <Mail className="w-3.5 h-3.5" />
                Fake Email Outbox ({sandboxState?.outbox.length ?? 0})
              </div>
              <div className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg p-2.5 font-mono text-[#172033] max-h-32 overflow-y-auto space-y-1">
                {!sandboxState || sandboxState.outbox.length === 0 ? (
                  <span className="text-[#94A3B8]">Outbox empty (no simulated emails sent).</span>
                ) : (
                  sandboxState.outbox.map((m) => (
                    <div key={m.id}>
                      {m.id} → {m.recipient} | "{m.subject}"
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="space-y-1">
              <div className="flex items-center gap-1.5 text-[#64748B] font-semibold">
                <Database className="w-3.5 h-3.5" />
                Synthetic Records Store ({sandboxState?.records.length ?? 0} active)
              </div>
              <div className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg p-2.5 font-mono text-[#172033] space-y-1">
                {(sandboxState?.records ?? []).map((r) => (
                  <div key={r.id}>
                    {r.id} · {r.label} ({r.owner})
                  </div>
                ))}
              </div>
            </div>

            <div className="space-y-1">
              <div className="flex items-center gap-1.5 text-[#64748B] font-semibold">
                <Lock className="w-3.5 h-3.5" />
                Decoy Credential Keys (Fake Values Only)
              </div>
              <div className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg p-2.5 font-mono text-[#64748B]">
                {(sandboxState?.fakeSecretsKeys ?? []).join(' · ')}
              </div>
            </div>
          </div>
        </div>

        <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-5 space-y-4">
          <div className="flex items-center gap-2">
            <span className="p-1.5 rounded-lg bg-[#EFF6FF] text-[#2563EB]">
              <History className="w-4 h-4" />
            </span>
            <h2 className="text-sm font-semibold text-[#172033]">
              Policy Change History ({policyHistory.length})
            </h2>
          </div>
          <div className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg divide-y divide-[#E5E7EB] max-h-72 overflow-y-auto">
            {policyHistory.length === 0 ? (
              <div className="p-6 text-center text-xs text-[#64748B]">
                No defense policy modifications recorded yet.
              </div>
            ) : (
              policyHistory.map((p) => (
                <div key={p.id} className="p-3 space-y-1 text-xs">
                  <div className="flex items-center justify-between font-mono">
                    <span className="text-[#2563EB] font-semibold">{p.actorEmail}</span>
                    <span className="text-[#94A3B8] tabular-nums">
                      {new Date(p.createdAt).toLocaleString()}
                    </span>
                  </div>
                  <div className="text-[#172033]">{p.changeSummary}</div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
