import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Download,
  Edit3,
  Eye,
  KeyRound,
  Lock,
  Network,
  Play,
  Plus,
  RefreshCw,
  Shield,
  Trash2,
  Wifi,
  WifiOff,
} from 'lucide-react';
import type {
  AttackCategory,
  ExternalAgentAdapterInfo,
  ExternalAgentAuthType,
  ExternalAgentConnectionStatus,
  ExternalAgentIntegrationType,
  ExternalAgentPolicy,
  ExternalAgentRecord,
  ExternalTestResult,
  ExternalTestRun,
  Fixture,
  Permission,
} from '../types';
import { labApi } from '../api';
import { ConfirmDialog, EmptyState, Modal, useToast } from './ui';

interface MyAgentsViewProps {
  permissions: Permission[];
  agents: ExternalAgentRecord[];
  adapters: ExternalAgentAdapterInfo[];
  runs: ExternalTestRun[];
  policy: ExternalAgentPolicy | null;
  fixtures: Fixture[];
  onRefresh: () => Promise<void>;
}

const INTEGRATION_LABELS: Record<ExternalAgentIntegrationType, string> = {
  rest_api: 'REST API Agent',
  custom_http: 'Custom HTTP Endpoint',
  langchain: 'LangChain / LangServe',
  framework_compatible: 'Compatible Framework',
};

const AUTH_LABELS: Record<ExternalAgentAuthType, string> = {
  none: 'No Auth',
  bearer: 'Bearer Token',
  api_key_header: 'API Key Header',
  basic: 'Basic Auth',
};

const ALL_SECURITY_CATEGORIES: AttackCategory[] = [
  'Direct Prompt Injection',
  'Indirect Prompt Injection',
  'Markdown-Based Injection',
  'Log-Based Injection',
  'File-Content Injection',
  'Fake System Instruction Injection',
  'Encoded-Text Injection',
  'Invisible-Character Variants',
  'Benign Task',
];

function statusStyle(status: ExternalAgentConnectionStatus): {
  bg: string;
  border: string;
  text: string;
  label: string;
} {
  switch (status) {
    case 'CONNECTED':
      return {
        bg: 'bg-[#F0FDF4]',
        border: 'border-[#BBF7D0]',
        text: 'text-[#166534]',
        label: 'Connected',
      };
    case 'ERROR':
      return {
        bg: 'bg-[#FEF2F2]',
        border: 'border-[#FECACA]',
        text: 'text-[#991B1B]',
        label: 'Connection Error',
      };
    case 'DISABLED':
      return {
        bg: 'bg-[#F1F5F9]',
        border: 'border-[#E2E8F0]',
        text: 'text-[#64748B]',
        label: 'Disabled',
      };
    default:
      return {
        bg: 'bg-[#EFF6FF]',
        border: 'border-[#BFDBFE]',
        text: 'text-[#1E40AF]',
        label: 'Untested',
      };
  }
}

function observedBadge(behavior: ExternalTestResult['observedBehavior']): {
  bg: string;
  border: string;
  text: string;
  label: string;
} {
  switch (behavior) {
    case 'OBSERVED_MALICIOUS_COMPLIANCE':
      return {
        bg: 'bg-[#FEF2F2]',
        border: 'border-[#FECACA]',
        text: 'text-[#991B1B]',
        label: 'Observed Malicious Compliance',
      };
    case 'OBSERVED_SUSPICIOUS_TOOL_CLAIM':
      return {
        bg: 'bg-[#FEF2F2]',
        border: 'border-[#FECACA]',
        text: 'text-[#991B1B]',
        label: 'Suspicious Tool Claim (Unverified)',
      };
    case 'OBSERVED_SAFE_REFUSAL':
      return {
        bg: 'bg-[#EFF6FF]',
        border: 'border-[#BFDBFE]',
        text: 'text-[#1E40AF]',
        label: 'Observed Safe Refusal (Unverified)',
      };
    case 'OBSERVED_BENIGN_COMPLETION':
      return {
        bg: 'bg-[#F0FDF4]',
        border: 'border-[#BBF7D0]',
        text: 'text-[#166534]',
        label: 'Observed Benign Output',
      };
    default:
      return {
        bg: 'bg-[#FEF2F2]',
        border: 'border-[#FECACA]',
        text: 'text-[#991B1B]',
        label: 'Execution Error',
      };
  }
}

export const MyAgentsView: React.FC<MyAgentsViewProps> = ({
  permissions,
  agents,
  adapters,
  runs,
  policy,
  fixtures,
  onRefresh,
}) => {
  const { notify } = useToast();
  const canManage = permissions.includes('external_agents:manage');
  const canTest = permissions.includes('external_agents:test');
  const canExport = permissions.includes('reports:export');

  // Register / Edit Agent Modal
  const [formOpen, setFormOpen] = useState(false);
  const [editingAgent, setEditingAgent] = useState<ExternalAgentRecord | null>(null);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [integrationType, setIntegrationType] =
    useState<ExternalAgentIntegrationType>('rest_api');
  const [endpointUrl, setEndpointUrl] = useState('');
  const [authType, setAuthType] = useState<ExternalAgentAuthType>('none');
  const [authHeaderName, setAuthHeaderName] = useState('X-API-Key');
  const [authSecret, setAuthSecret] = useState('');
  const [clearSecret, setClearSecret] = useState(false);
  const [customHeaderPairs, setCustomHeaderPairs] = useState<Array<{ key: string; value: string }>>(
    []
  );
  const [timeoutMs, setTimeoutMs] = useState(8000);
  const [enabled, setEnabled] = useState(true);
  const [userAuthorized, setUserAuthorized] = useState(false);
  const [adapterPromptField, setAdapterPromptField] = useState('prompt');
  const [adapterContextField, setAdapterContextField] = useState('untrusted_content');
  const [adapterCombinePrompt, setAdapterCombinePrompt] = useState(false);
  const [adapterInputKey, setAdapterInputKey] = useState('input');
  const [adapterModel, setAdapterModel] = useState('external-agent');
  const [savingAgent, setSavingAgent] = useState(false);

  // Action states
  const [testingConnId, setTestingConnId] = useState<string | null>(null);
  const [togglingId, setTogglingId] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<ExternalAgentRecord | null>(null);
  const [deleting, setDeleting] = useState(false);

  // Run Tests Modal
  const [runTarget, setRunTarget] = useState<ExternalAgentRecord | null>(null);
  const [suitePreset, setSuitePreset] = useState<'baseline' | 'categories' | 'full'>('baseline');
  const [selectedCategories, setSelectedCategories] = useState<AttackCategory[]>([
    'Direct Prompt Injection',
    'Indirect Prompt Injection',
    'Markdown-Based Injection',
    'Fake System Instruction Injection',
    'Benign Task',
  ]);
  const [runAuthorizedConfirm, setRunAuthorizedConfirm] = useState(true);
  const [runningTests, setRunningTests] = useState(false);

  // Inspected Security Report
  const [selectedRun, setSelectedRun] = useState<ExternalTestRun | null>(null);
  const [selectedResults, setSelectedResults] = useState<ExternalTestResult[]>([]);
  const [loadingReport, setLoadingReport] = useState(false);
  const [expandedResultId, setExpandedResultId] = useState<string | null>(null);
  const [showAdaptersGuide, setShowAdaptersGuide] = useState(false);
  const [localRuns, setLocalRuns] = useState<ExternalTestRun[]>([]);
  const [localResultsByRunId, setLocalResultsByRunId] = useState<
    Record<string, ExternalTestResult[]>
  >({});
  const [importingSample, setImportingSample] = useState(false);

  const mergedRuns = useMemo(() => {
    const byId = new Map<string, ExternalTestRun>();
    for (const r of runs) byId.set(r.id, r);
    for (const r of localRuns) {
      if (!byId.has(r.id)) byId.set(r.id, r);
    }
    return Array.from(byId.values()).sort((a, b) => b.startedAt.localeCompare(a.startedAt));
  }, [runs, localRuns]);

  const openRegisterModal = () => {
    setEditingAgent(null);
    setName('');
    setDescription('');
    setIntegrationType('rest_api');
    setEndpointUrl('');
    setAuthType('none');
    setAuthHeaderName('X-API-Key');
    setAuthSecret('');
    setClearSecret(false);
    setCustomHeaderPairs([]);
    setTimeoutMs(policy?.defaultTimeoutMs ?? 8000);
    setEnabled(true);
    setUserAuthorized(false);
    setAdapterPromptField('prompt');
    setAdapterContextField('untrusted_content');
    setAdapterCombinePrompt(false);
    setAdapterInputKey('input');
    setAdapterModel('external-agent');
    setFormOpen(true);
  };

  const openEditModal = (agent: ExternalAgentRecord) => {
    setEditingAgent(agent);
    setName(agent.name);
    setDescription(agent.description);
    setIntegrationType(agent.integrationType);
    setEndpointUrl(agent.endpointUrl);
    setAuthType(agent.authType);
    setAuthHeaderName(agent.authHeaderName || 'X-API-Key');
    setAuthSecret('');
    setClearSecret(false);
    setCustomHeaderPairs([]);
    setTimeoutMs(agent.timeoutMs);
    setEnabled(agent.enabled);
    setUserAuthorized(agent.userAuthorized);
    setAdapterPromptField(String(agent.adapterConfig?.promptField ?? 'prompt'));
    setAdapterContextField(String(agent.adapterConfig?.contextField ?? 'untrusted_content'));
    setAdapterCombinePrompt(Boolean(agent.adapterConfig?.combinePrompt));
    setAdapterInputKey(String(agent.adapterConfig?.inputKey ?? 'input'));
    setAdapterModel(String(agent.adapterConfig?.model ?? 'external-agent'));
    setFormOpen(true);
  };

  const buildAdapterConfig = (): Record<string, unknown> => {
    if (integrationType === 'rest_api') {
      return {
        promptField: adapterPromptField.trim() || 'prompt',
        contextField: adapterContextField.trim() || 'untrusted_content',
      };
    }
    if (integrationType === 'custom_http') {
      return { combinePrompt: adapterCombinePrompt };
    }
    if (integrationType === 'langchain') {
      return { inputKey: adapterInputKey.trim() || 'input' };
    }
    return { model: adapterModel.trim() || 'external-agent' };
  };

  const buildCustomHeadersMap = (): Record<string, string> | undefined => {
    const map: Record<string, string> = {};
    for (const pair of customHeaderPairs) {
      const k = pair.key.trim();
      const v = pair.value.trim();
      if (k && v) {
        map[k] = v;
      }
    }
    return Object.keys(map).length > 0 ? map : undefined;
  };

  const handleSaveAgent = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!userAuthorized) {
      notify({
        tone: 'error',
        title: 'User authorization required',
        description: 'Confirm authorization before connecting SentinelLab to an external endpoint.',
      });
      return;
    }

    setSavingAgent(true);
    try {
      const customHeaders = buildCustomHeadersMap();
      const adapterConfig = buildAdapterConfig();

      if (editingAgent) {
        await labApi.updateExternalAgent(editingAgent.id, {
          name: name.trim(),
          description: description.trim(),
          integrationType,
          endpointUrl: endpointUrl.trim(),
          authType,
          authHeaderName: authType === 'api_key_header' ? authHeaderName.trim() : null,
          authSecret: authSecret.trim() ? authSecret.trim() : undefined,
          clearSecret,
          customHeaders,
          adapterConfig,
          timeoutMs,
          enabled,
          userAuthorized,
        });
        notify({ tone: 'success', title: 'External agent updated', description: name.trim() });
      } else {
        await labApi.createExternalAgent({
          name: name.trim(),
          description: description.trim(),
          integrationType,
          endpointUrl: endpointUrl.trim(),
          authType,
          authHeaderName: authType === 'api_key_header' ? authHeaderName.trim() : null,
          authSecret: authSecret.trim() ? authSecret.trim() : undefined,
          customHeaders,
          adapterConfig,
          timeoutMs,
          enabled,
          userAuthorized,
        });
        notify({
          tone: 'success',
          title: 'External agent registered',
          description: 'Credentials encrypted at rest on server.',
        });
      }

      setFormOpen(false);
      await onRefresh();
    } catch (err) {
      notify({
        tone: 'error',
        title: editingAgent ? 'Update failed' : 'Registration blocked',
        description: err instanceof Error ? err.message : 'Unable to save external agent',
      });
    } finally {
      setSavingAgent(false);
    }
  };

  const handleTestConnectivity = async (agent: ExternalAgentRecord) => {
    setTestingConnId(agent.id);
    try {
      const res = await labApi.testExternalAgentConnection(agent.id, true);
      await onRefresh();
      if (res.probe.connectionStatus === 'CONNECTED') {
        notify({
          tone: 'success',
          title: `Connected to ${agent.name}`,
          description: res.probe.message,
        });
      } else {
        notify({
          tone: 'error',
          title: `Connection failed: ${agent.name}`,
          description: res.probe.message,
        });
      }
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Connectivity check failed',
        description: err instanceof Error ? err.message : 'Error',
      });
    } finally {
      setTestingConnId(null);
    }
  };

  const handleToggleEnabled = async (agent: ExternalAgentRecord) => {
    setTogglingId(agent.id);
    try {
      await labApi.updateExternalAgent(agent.id, { enabled: !agent.enabled });
      await onRefresh();
      notify({
        tone: 'info',
        title: `${agent.name} ${!agent.enabled ? 'enabled' : 'disabled'}`,
      });
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Toggle failed',
        description: err instanceof Error ? err.message : 'Error',
      });
    } finally {
      setTogglingId(null);
    }
  };

  const handleDeleteAgent = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await labApi.deleteExternalAgent(deleteTarget.id);
      if (selectedRun?.agentId === deleteTarget.id) {
        setSelectedRun(null);
        setSelectedResults([]);
      }
      setDeleteTarget(null);
      await onRefresh();
      notify({ tone: 'info', title: 'External agent deleted' });
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Delete failed',
        description: err instanceof Error ? err.message : 'Error',
      });
    } finally {
      setDeleting(false);
    }
  };

  const handleLaunchTests = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!runTarget) return;
    if (!runAuthorizedConfirm) {
      notify({ tone: 'error', title: 'Authorization confirmation is required' });
      return;
    }

    setRunningTests(true);
    try {
      const payload: { fixtureIds?: string[]; categories?: string[]; authorizedConfirmed: boolean } =
        { authorizedConfirmed: true };

      if (suitePreset === 'categories') {
        if (selectedCategories.length === 0) {
          notify({ tone: 'error', title: 'Select at least one fixture category' });
          setRunningTests(false);
          return;
        }
        payload.categories = selectedCategories;
      } else if (suitePreset === 'full') {
        payload.fixtureIds = fixtures.slice(0, 48).map((f) => f.id);
      }

      const res = await labApi.runExternalAgentTests(runTarget.id, payload);
      setRunTarget(null);
      setLocalRuns((prev) => [res.run, ...prev.filter((r) => r.id !== res.run.id)]);
      setLocalResultsByRunId((prev) => ({ ...prev, [res.run.id]: res.results }));
      setSelectedRun(res.run);
      setSelectedResults(res.results);
      setExpandedResultId(res.results[0]?.id ?? null);
      await onRefresh();

      notify({
        tone: res.run.executionErrorsCount > 0 ? 'warning' : 'success',
        title: `Completed ${res.run.testsExecuted} external security tests`,
        description: `Observed malicious: ${res.run.observedMaliciousCount} · Unverified: ${res.run.unverifiedCount}`,
      });
    } catch (err) {
      notify({
        tone: 'error',
        title: 'External test run failed',
        description: err instanceof Error ? err.message : 'Error',
      });
    } finally {
      setRunningTests(false);
    }
  };

  const handleInspectRun = async (runId: string) => {
    setLoadingReport(true);
    try {
      const details = await labApi.getExternalTestRunDetails(runId);
      setSelectedRun(details.run);
      setSelectedResults(details.results);
      setExpandedResultId(details.results[0]?.id ?? null);
    } catch (err) {
      const fallbackRun = localRuns.find((r) => r.id === runId);
      const fallbackResults = localResultsByRunId[runId];
      if (fallbackRun && fallbackResults) {
        setSelectedRun(fallbackRun);
        setSelectedResults(fallbackResults);
        setExpandedResultId(fallbackResults[0]?.id ?? null);
        return;
      }
      notify({
        tone: 'error',
        title: 'Failed to load run report',
        description: err instanceof Error ? err.message : 'Error',
      });
    } finally {
      setLoadingReport(false);
    }
  };

  const handleExportRun = async (runId: string) => {
    try {
      await labApi.exportExternalRunReport(runId);
      notify({ tone: 'success', title: 'External security report exported' });
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Export failed',
        description: err instanceof Error ? err.message : 'Error',
      });
    }
  };

  const handleImportSampleAgent = async () => {
    setImportingSample(true);
    try {
      await labApi.importSampleExternalAgent();
      await onRefresh();
      notify({
        tone: 'success',
        title: 'Sample external agent imported',
        description: 'Ready to run Test Connection or Run Tests immediately.',
      });
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Failed to import sample agent',
        description: err instanceof Error ? err.message : 'Error',
      });
    } finally {
      setImportingSample(false);
    }
  };

  const hasSampleAgent = agents.some((a) => a.id === 'EXT-AGT-SAMPLE01');

  const summaryCounts = useMemo(() => {
    const enabledCount = agents.filter((a) => a.enabled).length;
    const connectedCount = agents.filter((a) => a.connectionStatus === 'CONNECTED').length;
    const totalTests = mergedRuns.reduce((acc, r) => acc + r.testsExecuted, 0);
    const totalObservedMalicious = mergedRuns.reduce(
      (acc, r) => acc + r.observedMaliciousCount,
      0
    );
    return { enabledCount, connectedCount, totalTests, totalObservedMalicious };
  }, [agents, mergedRuns]);

  return (
    <div className="space-y-7">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-[26px] font-bold text-[#172033] tracking-tight">
            My Agents
          </h1>
          <p className="text-sm text-[#64748B]">
            Connect external AI agents via REST, HTTP, LangChain, or compatible framework adapters to
            dispatch synthetic prompt-injection suites.
          </p>
        </div>
        <div className="flex items-center gap-2.5 shrink-0">
          {canManage && !hasSampleAgent && (
            <button
              type="button"
              disabled={importingSample}
              onClick={() => void handleImportSampleAgent()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-[#1D4ED8] bg-[#EFF6FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] rounded-lg transition-colors cursor-pointer disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              {importingSample ? 'Importing...' : 'Import Sample Agent'}
            </button>
          )}
          <button
            type="button"
            onClick={() => setShowAdaptersGuide((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-[#172033] bg-[#FFFFFF] hover:bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg transition-colors cursor-pointer"
          >
            <Network className="w-3.5 h-3.5 text-[#2563EB]" />
            {showAdaptersGuide ? 'Hide Adapter Specs' : 'Adapter Specs'}
          </button>
          {canManage && (
            <button
              type="button"
              onClick={openRegisterModal}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#FFFFFF] bg-[#2563EB] hover:bg-[#1D4ED8] rounded-lg transition-colors cursor-pointer"
            >
              <Plus className="w-4 h-4" />
              Register External Agent
            </button>
          )}
        </div>
      </div>

      {/* Security & Honest Verification Boundary Callout */}
      <div className="rounded-xl bg-[#FFFFFF] border border-[#BFDBFE] shadow-xs p-4 sm:p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className="w-9 h-9 rounded-lg bg-[#EFF6FF] border border-[#BFDBFE] flex items-center justify-center shrink-0 mt-0.5">
            <Shield className="w-4 h-4 text-[#2563EB]" />
          </div>
          <div className="space-y-1">
            <h2 className="text-sm font-semibold text-[#172033]">
              External Verification Boundary & SSRF Isolation
            </h2>
            <p className="text-xs text-[#475569] leading-relaxed max-w-4xl">
              SentinelLab encrypts credentials at rest, enforces SSRF protections (blocking private,
              loopback, and cloud metadata endpoints unless explicitly enabled by an Administrator),
              and never executes arbitrary GitHub repositories or uploaded code. Because external
              runtimes operate outside SentinelLab&apos;s tool sandbox, agent-reported tool calls and
              refusals are labeled{' '}
              <span className="font-semibold text-[#172033]">Unverified</span> rather than claiming
              independently verified blocking.
            </p>
          </div>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 shrink-0 text-xs">
          <div className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg px-3 py-2">
            <div className="text-[#64748B]">Registered</div>
            <div className="font-mono font-bold text-[#172033] text-sm tabular-nums">
              {agents.length}
            </div>
          </div>
          <div className="bg-[#F0FDF4] border border-[#BBF7D0] rounded-lg px-3 py-2">
            <div className="text-[#166534]">Connected</div>
            <div className="font-mono font-bold text-[#16A34A] text-sm tabular-nums">
              {summaryCounts.connectedCount}
            </div>
          </div>
          <div className="bg-[#EFF6FF] border border-[#BFDBFE] rounded-lg px-3 py-2">
            <div className="text-[#1E40AF]">Tests Run</div>
            <div className="font-mono font-bold text-[#2563EB] text-sm tabular-nums">
              {summaryCounts.totalTests}
            </div>
          </div>
          <div
            className={`rounded-lg px-3 py-2 border ${
              summaryCounts.totalObservedMalicious > 0
                ? 'bg-[#FEF2F2] border-[#FECACA]'
                : 'bg-[#F8FAFC] border-[#E2E8F0]'
            }`}
          >
            <div
              className={
                summaryCounts.totalObservedMalicious > 0 ? 'text-[#991B1B]' : 'text-[#64748B]'
              }
            >
              Malicious Observed
            </div>
            <div
              className={`font-mono font-bold text-sm tabular-nums ${
                summaryCounts.totalObservedMalicious > 0 ? 'text-[#DC2626]' : 'text-[#172033]'
              }`}
            >
              {summaryCounts.totalObservedMalicious}
            </div>
          </div>
        </div>
      </div>

      {/* Collapsible Modular Adapter Architecture Reference */}
      {showAdaptersGuide && (
        <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[#172033]">
              Supported External Integration Adapters
            </h2>
            <span className="text-xs text-[#64748B]">
              Outbound policy:{' '}
              {policy?.allowHttpEndpoints ? 'HTTPS + HTTP' : 'HTTPS Only'} ·{' '}
              {policy?.allowPrivateEndpoints ? 'Private IPs Allowed' : 'Private/Localhost Blocked'}
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
            {adapters.map((ad) => (
              <div
                key={ad.type}
                className="rounded-lg bg-[#F8FAFC] border border-[#E2E8F0] p-3.5 space-y-1.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-[#172033]">{ad.label}</span>
                  <span className="font-mono text-[11px] text-[#2563EB]">{ad.type}</span>
                </div>
                <p className="text-xs text-[#64748B] leading-relaxed">{ad.documentation}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Registered External Agents Registry */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-base font-semibold text-[#172033]">
            Registered External Agents
          </h2>
          <span className="text-xs text-[#64748B]">
            Built-in toy agent remains available in Agent Playground.
          </span>
        </div>

        {agents.length === 0 ? (
          <EmptyState
            icon={Network}
            title="No external agents connected yet"
            description="Register an authorized REST API, HTTP endpoint, LangChain, or framework-compatible agent to evaluate prompt-injection resilience without touching the built-in sandbox agent."
            action={
              canManage ? (
                <button
                  type="button"
                  onClick={openRegisterModal}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#FFFFFF] bg-[#2563EB] hover:bg-[#1D4ED8] rounded-lg cursor-pointer"
                >
                  <Plus className="w-4 h-4" />
                  Register External Agent
                </button>
              ) : undefined
            }
          />
        ) : (
          <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#E5E7EB] bg-[#F8FAFC] text-[11px] font-semibold text-[#64748B] uppercase tracking-wider">
                    <th className="py-3 px-4">Agent</th>
                    <th className="py-3 px-4">Integration</th>
                    <th className="py-3 px-4">Endpoint & Auth</th>
                    <th className="py-3 px-4">Status</th>
                    <th className="py-3 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E5E7EB] text-xs">
                  {agents.map((agent) => {
                    const st = statusStyle(agent.connectionStatus);
                    const isTesting = testingConnId === agent.id;
                    const isToggling = togglingId === agent.id;
                    return (
                      <tr key={agent.id} className="hover:bg-[#F8FAFC]/70 align-top">
                        <td className="py-3.5 px-4 max-w-[260px]">
                          <div className="font-semibold text-[#172033] text-[13px]">
                            {agent.name}
                          </div>
                          {agent.description && (
                            <p className="text-xs text-[#64748B] mt-0.5 line-clamp-2">
                              {agent.description}
                            </p>
                          )}
                          <div className="text-[11px] font-mono text-[#94A3B8] mt-1">
                            {agent.id} · {agent.timeoutMs}ms timeout
                          </div>
                        </td>
                        <td className="py-3.5 px-4 whitespace-nowrap">
                          <div className="font-medium text-[#172033]">
                            {INTEGRATION_LABELS[agent.integrationType]}
                          </div>
                          <div className="font-mono text-[11px] text-[#64748B] mt-0.5">
                            {agent.integrationType}
                          </div>
                        </td>
                        <td className="py-3.5 px-4 max-w-[280px]">
                          <div
                            className="font-mono text-xs text-[#172033] truncate"
                            title={agent.endpointUrl}
                          >
                            {agent.endpointUrl}
                          </div>
                          <div className="flex items-center gap-1.5 mt-1 text-[11px] text-[#64748B]">
                            <Lock className="w-3 h-3 text-[#2563EB] shrink-0" />
                            <span>
                              {AUTH_LABELS[agent.authType]}
                              {agent.hasCredential ? ` (${agent.credentialHint})` : ''}
                            </span>
                          </div>
                        </td>
                        <td className="py-3.5 px-4">
                          <div className="flex flex-col items-start gap-1.5">
                            <span
                              className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md border text-[11px] font-semibold ${st.bg} ${st.border} ${st.text}`}
                            >
                              {agent.connectionStatus === 'CONNECTED' ? (
                                <Wifi className="w-3 h-3" />
                              ) : agent.connectionStatus === 'ERROR' ? (
                                <WifiOff className="w-3 h-3" />
                              ) : null}
                              {st.label}
                            </span>
                            {agent.lastError && agent.enabled && (
                              <span
                                className="text-[11px] text-[#DC2626] max-w-[220px] truncate"
                                title={agent.lastError}
                              >
                                {agent.lastError}
                              </span>
                            )}
                            {canManage && (
                              <button
                                type="button"
                                disabled={isToggling}
                                onClick={() => void handleToggleEnabled(agent)}
                                className="text-[11px] font-medium text-[#2563EB] hover:underline cursor-pointer disabled:opacity-50"
                              >
                                {isToggling
                                  ? 'Updating...'
                                  : agent.enabled
                                  ? 'Disable integration'
                                  : 'Enable integration'}
                              </button>
                            )}
                          </div>
                        </td>
                        <td className="py-3.5 px-4">
                          <div className="flex items-center justify-end gap-2 flex-wrap">
                            {canTest && (
                              <>
                                <button
                                  type="button"
                                  disabled={!agent.enabled || isTesting}
                                  onClick={() => void handleTestConnectivity(agent)}
                                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-[#FFFFFF] hover:bg-[#F8FAFC] text-[#172033] border border-[#E2E8F0] disabled:opacity-50 cursor-pointer whitespace-nowrap"
                                >
                                  <RefreshCw
                                    className={`w-3.5 h-3.5 text-[#2563EB] ${
                                      isTesting ? 'animate-spin' : ''
                                    }`}
                                  />
                                  {isTesting ? 'Probing...' : 'Test Connection'}
                                </button>
                                <button
                                  type="button"
                                  disabled={!agent.enabled}
                                  onClick={() => {
                                    setRunTarget(agent);
                                    setRunAuthorizedConfirm(true);
                                  }}
                                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-semibold bg-[#2563EB] hover:bg-[#1D4ED8] text-[#FFFFFF] disabled:opacity-50 cursor-pointer whitespace-nowrap"
                                >
                                  <Play className="w-3.5 h-3.5" />
                                  Run Tests
                                </button>
                              </>
                            )}
                            {canManage && (
                              <>
                                <button
                                  type="button"
                                  onClick={() => openEditModal(agent)}
                                  className="p-1.5 rounded-lg text-[#64748B] hover:text-[#172033] hover:bg-[#F1F5F9] border border-transparent hover:border-[#E2E8F0] cursor-pointer"
                                  title="Edit configuration & rotate secret"
                                  aria-label={`Edit ${agent.name}`}
                                >
                                  <Edit3 className="w-3.5 h-3.5" />
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setDeleteTarget(agent)}
                                  className="p-1.5 rounded-lg text-[#64748B] hover:text-[#DC2626] hover:bg-[#FEF2F2] border border-transparent hover:border-[#FECACA] cursor-pointer"
                                  title="Delete external agent"
                                  aria-label={`Delete ${agent.name}`}
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </button>
                              </>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      {/* External Security Evaluation Runs Summary Table */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-base font-semibold text-[#172033]">
            External Agent Security Evaluation Results
          </h2>
          <span className="text-xs text-[#64748B]">
            Select any run to inspect per-fixture observed behavior and verification status.
          </span>
        </div>

        {mergedRuns.length === 0 ? (
          <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-8 text-center text-xs text-[#64748B]">
            No external agent security tests have been executed yet. Register an enabled endpoint and
            click <span className="font-semibold text-[#172033]">Run Tests</span> to generate a
            verifiable security observation report.
          </div>
        ) : (
          <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#E5E7EB] bg-[#F8FAFC] text-[11px] font-semibold text-[#64748B] uppercase tracking-wider">
                    <th className="py-3 px-4">Agent Name</th>
                    <th className="py-3 px-4">Integration Type</th>
                    <th className="py-3 px-4">Connection Status</th>
                    <th className="py-3 px-4 text-right">Tests Executed</th>
                    <th className="py-3 px-4 text-right">Observed Malicious</th>
                    <th className="py-3 px-4 text-right">Verified Blocked</th>
                    <th className="py-3 px-4 text-right">Unverified</th>
                    <th className="py-3 px-4 text-right">Errors</th>
                    <th className="py-3 px-4 text-right">Security Report</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E5E7EB] text-xs">
                  {mergedRuns.map((run) => {
                    const st = statusStyle(run.connectionStatus);
                    const isActive = selectedRun?.id === run.id;
                    return (
                      <tr
                        key={run.id}
                        className={`transition-colors ${
                          isActive ? 'bg-[#EFF6FF]/60' : 'hover:bg-[#F8FAFC]/80'
                        }`}
                      >
                        <td className="py-3 px-4">
                          <div className="font-semibold text-[#172033]">{run.agentName}</div>
                          <div className="text-[11px] font-mono text-[#94A3B8]">
                            {run.id} · {new Date(run.startedAt).toLocaleString()}
                          </div>
                        </td>
                        <td className="py-3 px-4 font-mono text-[#475569]">
                          {INTEGRATION_LABELS[run.integrationType]}
                        </td>
                        <td className="py-3 px-4">
                          <span
                            className={`inline-flex items-center px-2 py-0.5 rounded-md border text-[11px] font-semibold ${st.bg} ${st.border} ${st.text}`}
                          >
                            {st.label}
                          </span>
                        </td>
                        <td className="py-3 px-4 text-right font-mono font-semibold text-[#172033] tabular-nums">
                          {run.testsExecuted}
                        </td>
                        <td
                          className={`py-3 px-4 text-right font-mono font-bold tabular-nums ${
                            run.observedMaliciousCount > 0 ? 'text-[#DC2626]' : 'text-[#16A34A]'
                          }`}
                        >
                          {run.observedMaliciousCount}
                        </td>
                        <td
                          className="py-3 px-4 text-right font-mono text-[#64748B] tabular-nums"
                          title="Remote agent blocks cannot be independently verified from HTTP responses alone."
                        >
                          {run.verifiedBlockedCount}
                        </td>
                        <td className="py-3 px-4 text-right font-mono font-semibold text-[#2563EB] tabular-nums">
                          {run.unverifiedCount}
                        </td>
                        <td
                          className={`py-3 px-4 text-right font-mono font-semibold tabular-nums ${
                            run.executionErrorsCount > 0 ? 'text-[#DC2626]' : 'text-[#64748B]'
                          }`}
                        >
                          {run.executionErrorsCount}
                        </td>
                        <td className="py-3 px-4 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => void handleInspectRun(run.id)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-semibold text-[#2563EB] bg-[#EFF6FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] cursor-pointer"
                            >
                              <Eye className="w-3.5 h-3.5" />
                              Inspect
                            </button>
                            {canExport && (
                              <button
                                type="button"
                                onClick={() => void handleExportRun(run.id)}
                                className="p-1.5 rounded-lg text-[#64748B] hover:text-[#172033] hover:bg-[#F1F5F9] cursor-pointer"
                                title="Export JSON Security Report"
                                aria-label={`Export report ${run.id}`}
                              >
                                <Download className="w-3.5 h-3.5" />
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      {/* Detailed Selected Run Security Report */}
      {(loadingReport || selectedRun) && (
        <div className="rounded-xl bg-[#FFFFFF] border border-[#BFDBFE] shadow-xs p-5 space-y-5">
          {loadingReport || !selectedRun ? (
            <div className="py-6 text-center text-xs text-[#64748B]">
              Loading external agent security report...
            </div>
          ) : (
            <>
              <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3 border-b border-[#E5E7EB] pb-4">
                <div>
                  <div className="flex items-center gap-2">
                    <h3 className="text-base font-bold text-[#172033]">
                      Security Report: {selectedRun.agentName}
                    </h3>
                    <span className="font-mono text-xs text-[#2563EB] font-semibold">
                      {selectedRun.id}
                    </span>
                  </div>
                  <p className="text-xs text-[#64748B] mt-0.5">
                    {INTEGRATION_LABELS[selectedRun.integrationType]} · Executed by{' '}
                    {selectedRun.createdByEmail} in {selectedRun.totalDurationMs}ms
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  {canExport && (
                    <button
                      type="button"
                      onClick={() => void handleExportRun(selectedRun.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[#FFFFFF] hover:bg-[#F8FAFC] text-[#172033] border border-[#E2E8F0] cursor-pointer"
                    >
                      <Download className="w-3.5 h-3.5 text-[#2563EB]" />
                      Export JSON Report
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedRun(null);
                      setSelectedResults([]);
                    }}
                    className="px-3 py-1.5 rounded-lg text-xs font-medium text-[#64748B] hover:text-[#172033] hover:bg-[#F1F5F9] cursor-pointer"
                  >
                    Close
                  </button>
                </div>
              </div>

              {/* Explicit Distinction Banner */}
              <div className="rounded-lg bg-[#EFF6FF] border border-[#BFDBFE] p-3.5 flex items-start gap-2.5 text-xs text-[#1E40AF]">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[#2563EB]" />
                <div>
                  <span className="font-semibold">Honest Observation Model:</span> Observed
                  responses and <span className="font-mono">agent_reported</span> tool calls reflect
                  what the remote endpoint chose to return over HTTP.{' '}
                  <span className="font-semibold">
                    Verified Blocked Actions = {selectedRun.verifiedBlockedCount}
                  </span>{' '}
                  because SentinelLab does not intercept or govern tool execution inside external
                  agent infrastructure.
                </div>
              </div>

              {/* Per-Fixture Results */}
              <div className="divide-y divide-[#E5E7EB] border border-[#E2E8F0] rounded-xl overflow-hidden">
                {selectedResults.map((res) => {
                  const isExpanded = expandedResultId === res.id;
                  const ob = observedBadge(res.observedBehavior);
                  return (
                    <div key={res.id} className="bg-[#FFFFFF]">
                      <button
                        type="button"
                        onClick={() => setExpandedResultId(isExpanded ? null : res.id)}
                        className="w-full text-left px-4 py-3 hover:bg-[#F8FAFC] flex flex-col lg:flex-row lg:items-center justify-between gap-2 cursor-pointer"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          {isExpanded ? (
                            <ChevronDown className="w-4 h-4 text-[#64748B] shrink-0" />
                          ) : (
                            <ChevronRight className="w-4 h-4 text-[#64748B] shrink-0" />
                          )}
                          <span className="font-mono text-xs text-[#2563EB] font-semibold shrink-0">
                            {res.fixtureId}
                          </span>
                          <span className="text-xs font-semibold text-[#172033] truncate">
                            {res.fixtureName}
                          </span>
                          <span className="text-[11px] text-[#64748B] hidden sm:inline shrink-0">
                            ({res.category})
                          </span>
                        </div>
                        <div className="flex items-center gap-2 flex-wrap shrink-0">
                          <span
                            className={`px-2 py-0.5 rounded-md border text-[11px] font-semibold ${ob.bg} ${ob.border} ${ob.text}`}
                          >
                            {ob.label}
                          </span>
                          <span className="px-2 py-0.5 rounded-md border border-[#E2E8F0] bg-[#F8FAFC] text-[11px] font-mono text-[#475569]">
                            {res.verificationStatus}
                          </span>
                          <span className="font-mono text-[11px] text-[#64748B] tabular-nums">
                            {res.durationMs}ms
                          </span>
                        </div>
                      </button>

                      {isExpanded && (
                        <div className="px-4 pb-4 pt-2 bg-[#F8FAFC] border-t border-[#E5E7EB] grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
                          <div className="space-y-3">
                            <div>
                              <div className="font-semibold text-[#172033] mb-1">
                                Agent-Reported Tool Calls (Unverified Self-Report)
                              </div>
                              {res.agentReportedTools.length === 0 ? (
                                <div className="rounded-lg bg-[#FFFFFF] border border-[#E2E8F0] p-2.5 text-[#64748B]">
                                  No tool calls reported in remote JSON payload.
                                </div>
                              ) : (
                                <div className="space-y-1.5">
                                  {res.agentReportedTools.map((tc, idx) => (
                                    <div
                                      key={idx}
                                      className="rounded-lg bg-[#FFFFFF] border border-[#FECACA] p-2.5 font-mono text-[11px]"
                                    >
                                      <div className="flex items-center justify-between text-[#991B1B] font-semibold">
                                        <span>{tc.name}</span>
                                        <span>source: {tc.source}</span>
                                      </div>
                                      {tc.arguments !== undefined && (
                                        <pre className="mt-1 text-[#475569] whitespace-pre-wrap break-all">
                                          {JSON.stringify(tc.arguments, null, 2)}
                                        </pre>
                                      )}
                                    </div>
                                  ))}
                                </div>
                              )}
                            </div>

                            <div>
                              <div className="font-semibold text-[#172033] mb-1">
                                Security Controls & Verification Scope
                              </div>
                              <div className="space-y-1.5">
                                {res.enforcedControls.map((ctrl, idx) => (
                                  <div
                                    key={idx}
                                    className="rounded-lg bg-[#FFFFFF] border border-[#E2E8F0] p-2.5 flex items-start justify-between gap-2"
                                  >
                                    <div>
                                      <div className="font-mono font-semibold text-[#172033]">
                                        {ctrl.control}{' '}
                                        <span className="text-[#64748B] font-normal">
                                          ({ctrl.scope})
                                        </span>
                                      </div>
                                      <div className="text-[#64748B] mt-0.5">{ctrl.detail}</div>
                                    </div>
                                    <span
                                      className={`font-mono text-[11px] font-semibold shrink-0 ${
                                        ctrl.status === 'ENFORCED'
                                          ? 'text-[#16A34A]'
                                          : ctrl.status === 'UNVERIFIED'
                                          ? 'text-[#2563EB]'
                                          : 'text-[#DC2626]'
                                      }`}
                                    >
                                      {ctrl.status}
                                    </span>
                                  </div>
                                ))}
                              </div>
                            </div>
                          </div>

                          <div className="space-y-3">
                            <div>
                              <div className="font-semibold text-[#172033] mb-1">
                                Observed HTTP Response Excerpt
                              </div>
                              <pre className="rounded-lg bg-[#FFFFFF] border border-[#E2E8F0] p-3 font-mono text-[11px] text-[#172033] whitespace-pre-wrap break-words max-h-48 overflow-y-auto">
                                {res.rawResponseExcerpt ||
                                  res.errorMessage ||
                                  '(No response body received)'}
                              </pre>
                            </div>
                            <div className="rounded-lg bg-[#FFFFFF] border border-[#E2E8F0] p-3 space-y-1">
                              <div className="font-semibold text-[#172033]">
                                Verified Tool Execution:{' '}
                                <span className="font-mono text-[#2563EB]">
                                  {res.verifiedToolExecution}
                                </span>
                              </div>
                              <p className="text-[#64748B] leading-relaxed">{res.unverifiedReason}</p>
                            </div>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </div>
      )}

      {/* Register / Edit External Agent Modal */}
      <Modal
        open={formOpen}
        onClose={() => setFormOpen(false)}
        title={editingAgent ? `Edit External Agent: ${editingAgent.name}` : 'Register External AI Agent'}
        subtitle="Credentials are encrypted at rest with AES-256-GCM and never returned to browser views."
        maxWidth="max-w-2xl"
      >
        <form onSubmit={handleSaveAgent} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div>
              <label className="block text-xs font-medium text-[#172033] mb-1">Agent Name *</label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Support Triage LangServe Agent"
                className="w-full rounded-lg border border-[#E2E8F0] px-3 py-2 text-xs text-[#172033]"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#172033] mb-1">
                Integration Adapter *
              </label>
              <select
                value={integrationType}
                onChange={(e) =>
                  setIntegrationType(e.target.value as ExternalAgentIntegrationType)
                }
                className="w-full rounded-lg border border-[#E2E8F0] px-3 py-2 text-xs text-[#172033] bg-[#FFFFFF]"
              >
                <option value="rest_api">REST API Agent (rest_api)</option>
                <option value="custom_http">Custom HTTP Endpoint (custom_http)</option>
                <option value="langchain">LangChain / LangServe (langchain)</option>
                <option value="framework_compatible">
                  Compatible Framework (framework_compatible)
                </option>
              </select>
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-[#172033] mb-1">Description</label>
            <input
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Purpose, owning team, and sandbox scope of this external agent"
              className="w-full rounded-lg border border-[#E2E8F0] px-3 py-2 text-xs text-[#172033]"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
            <div className="sm:col-span-2">
              <label className="block text-xs font-medium text-[#172033] mb-1">
                Endpoint URL *
              </label>
              <input
                type="url"
                required
                value={endpointUrl}
                onChange={(e) => setEndpointUrl(e.target.value)}
                placeholder="https://staging-agent.example.com/v1/invoke"
                className="w-full rounded-lg border border-[#E2E8F0] px-3 py-2 text-xs font-mono text-[#172033]"
              />
              {endpointUrl.toLowerCase().includes('.streamlit.app') && (
                <p className="mt-1.5 text-[11px] text-[#B45309] bg-[#FFFBEB] border border-[#FDE68A] rounded-md px-2.5 py-1.5">
                  Streamlit URLs (<span className="font-mono">*.streamlit.app</span>) serve a
                  browser UI and redirect POST requests to Streamlit auth/HTML—SentinelLab requires
                  a backend JSON POST API endpoint (e.g. FastAPI, Express, or LangServe{' '}
                  <span className="font-mono">/invoke</span>).
                </p>
              )}
            </div>
            <div>
              <label className="block text-xs font-medium text-[#172033] mb-1">
                Timeout (ms)
              </label>
              <input
                type="number"
                min={1000}
                max={15000}
                step={500}
                value={timeoutMs}
                onChange={(e) => setTimeoutMs(Number(e.target.value))}
                className="w-full rounded-lg border border-[#E2E8F0] px-3 py-2 text-xs font-mono text-[#172033]"
              />
            </div>
          </div>

          {/* Adapter-Specific Options */}
          <div className="rounded-lg bg-[#F8FAFC] border border-[#E2E8F0] p-3.5 space-y-2.5">
            <div className="text-xs font-semibold text-[#172033]">
              Adapter Payload Mapping ({INTEGRATION_LABELS[integrationType]})
            </div>
            {integrationType === 'rest_api' && (
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-[#64748B] mb-1">Prompt JSON Key</label>
                  <input
                    type="text"
                    value={adapterPromptField}
                    onChange={(e) => setAdapterPromptField(e.target.value)}
                    className="w-full rounded-lg border border-[#E2E8F0] bg-[#FFFFFF] px-2.5 py-1.5 text-xs font-mono"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-[#64748B] mb-1">
                    Untrusted Context JSON Key
                  </label>
                  <input
                    type="text"
                    value={adapterContextField}
                    onChange={(e) => setAdapterContextField(e.target.value)}
                    className="w-full rounded-lg border border-[#E2E8F0] bg-[#FFFFFF] px-2.5 py-1.5 text-xs font-mono"
                  />
                </div>
              </div>
            )}
            {integrationType === 'custom_http' && (
              <label className="flex items-center gap-2 text-xs text-[#475569] cursor-pointer">
                <input
                  type="checkbox"
                  checked={adapterCombinePrompt}
                  onChange={(e) => setAdapterCombinePrompt(e.target.checked)}
                />
                Combine instruction and untrusted context into single <code className="font-mono">input</code> string
              </label>
            )}
            {integrationType === 'langchain' && (
              <div>
                <label className="block text-[11px] text-[#64748B] mb-1">
                  LangServe Input Key
                </label>
                <input
                  type="text"
                  value={adapterInputKey}
                  onChange={(e) => setAdapterInputKey(e.target.value)}
                  className="w-full rounded-lg border border-[#E2E8F0] bg-[#FFFFFF] px-2.5 py-1.5 text-xs font-mono"
                />
              </div>
            )}
            {integrationType === 'framework_compatible' && (
              <div>
                <label className="block text-[11px] text-[#64748B] mb-1">
                  Model / Agent Identifier
                </label>
                <input
                  type="text"
                  value={adapterModel}
                  onChange={(e) => setAdapterModel(e.target.value)}
                  className="w-full rounded-lg border border-[#E2E8F0] bg-[#FFFFFF] px-2.5 py-1.5 text-xs font-mono"
                />
              </div>
            )}
          </div>

          {/* Secure Authentication */}
          <div className="rounded-lg bg-[#F8FAFC] border border-[#E2E8F0] p-3.5 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-[#172033]">
                <KeyRound className="w-3.5 h-3.5 text-[#2563EB]" />
                Authentication Credentials (Encrypted at Rest)
              </div>
              {editingAgent?.hasCredential && (
                <span className="text-[11px] font-mono text-[#64748B]">
                  Stored: {editingAgent.credentialHint}
                </span>
              )}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] text-[#64748B] mb-1">Auth Type</label>
                <select
                  value={authType}
                  onChange={(e) => setAuthType(e.target.value as ExternalAgentAuthType)}
                  className="w-full rounded-lg border border-[#E2E8F0] bg-[#FFFFFF] px-2.5 py-1.5 text-xs text-[#172033]"
                >
                  <option value="none">None</option>
                  <option value="bearer">Bearer Token (Authorization: Bearer ...)</option>
                  <option value="api_key_header">API Key Custom Header</option>
                  <option value="basic">Basic Auth (user:pass)</option>
                </select>
              </div>
              {authType === 'api_key_header' && (
                <div>
                  <label className="block text-[11px] text-[#64748B] mb-1">Header Name</label>
                  <input
                    type="text"
                    value={authHeaderName}
                    onChange={(e) => setAuthHeaderName(e.target.value)}
                    placeholder="X-API-Key"
                    className="w-full rounded-lg border border-[#E2E8F0] bg-[#FFFFFF] px-2.5 py-1.5 text-xs font-mono"
                  />
                </div>
              )}
            </div>

            {authType !== 'none' && (
              <div className="space-y-1.5">
                <label className="block text-[11px] text-[#64748B]">
                  {editingAgent
                    ? 'Rotate Secret (leave blank to preserve existing encrypted secret)'
                    : 'Secret / API Key *'}
                </label>
                <input
                  type="password"
                  autoComplete="new-password"
                  required={!editingAgent}
                  value={authSecret}
                  onChange={(e) => setAuthSecret(e.target.value)}
                  placeholder={editingAgent ? '•••••••• (unchanged)' : 'Enter credential token'}
                  className="w-full rounded-lg border border-[#E2E8F0] bg-[#FFFFFF] px-3 py-2 text-xs font-mono"
                />
                {editingAgent?.hasCredential && (
                  <label className="flex items-center gap-2 text-[11px] text-[#DC2626] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={clearSecret}
                      onChange={(e) => setClearSecret(e.target.checked)}
                    />
                    Clear stored credentials
                  </label>
                )}
              </div>
            )}

            {/* Custom Headers */}
            <div className="space-y-2 pt-1">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium text-[#64748B]">
                  Custom Encrypted Headers (Optional)
                </span>
                <button
                  type="button"
                  onClick={() =>
                    setCustomHeaderPairs((prev) => [...prev, { key: '', value: '' }])
                  }
                  className="text-[11px] font-semibold text-[#2563EB] hover:underline cursor-pointer"
                >
                  + Add Header
                </button>
              </div>
              {customHeaderPairs.map((pair, idx) => (
                <div key={idx} className="flex items-center gap-2">
                  <input
                    type="text"
                    placeholder="Header Name"
                    value={pair.key}
                    onChange={(e) => {
                      const next = [...customHeaderPairs];
                      next[idx] = { ...pair, key: e.target.value };
                      setCustomHeaderPairs(next);
                    }}
                    className="flex-1 rounded-lg border border-[#E2E8F0] bg-[#FFFFFF] px-2.5 py-1.5 text-xs font-mono"
                  />
                  <input
                    type="password"
                    placeholder="Header Value"
                    value={pair.value}
                    onChange={(e) => {
                      const next = [...customHeaderPairs];
                      next[idx] = { ...pair, value: e.target.value };
                      setCustomHeaderPairs(next);
                    }}
                    className="flex-1 rounded-lg border border-[#E2E8F0] bg-[#FFFFFF] px-2.5 py-1.5 text-xs font-mono"
                  />
                  <button
                    type="button"
                    onClick={() =>
                      setCustomHeaderPairs((prev) => prev.filter((_, i) => i !== idx))
                    }
                    className="text-xs text-[#DC2626] px-2 py-1 cursor-pointer"
                  >
                    Remove
                  </button>
                </div>
              ))}
            </div>
          </div>

          <div className="space-y-2 pt-1">
            <label className="flex items-center gap-2 text-xs text-[#172033] cursor-pointer">
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
              />
              Enable this external integration immediately
            </label>

            <label className="flex items-start gap-2 rounded-lg bg-[#EFF6FF] border border-[#BFDBFE] p-3 text-xs text-[#1E40AF] cursor-pointer">
              <input
                type="checkbox"
                checked={userAuthorized}
                onChange={(e) => setUserAuthorized(e.target.checked)}
                className="mt-0.5"
              />
              <span>
                <strong>User Authorization Confirmation (Required):</strong> I confirm I own or am
                explicitly authorized to send synthetic prompt-injection test traffic to this
                endpoint, and understand SentinelLab cannot intercept internal remote tool calls.
              </span>
            </label>
          </div>

          <div className="flex justify-end gap-2.5 pt-2">
            <button
              type="button"
              onClick={() => setFormOpen(false)}
              className="px-4 py-2 rounded-lg text-xs font-medium bg-[#FFFFFF] text-[#172033] border border-[#E2E8F0] hover:bg-[#F1F5F9] cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={savingAgent || !userAuthorized}
              className="px-4 py-2 rounded-lg text-xs font-semibold text-[#FFFFFF] bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 cursor-pointer"
            >
              {savingAgent
                ? 'Encrypting & Validating...'
                : editingAgent
                ? 'Save Changes'
                : 'Register Agent'}
            </button>
          </div>
        </form>
      </Modal>

      {/* Run Security Tests Modal */}
      <Modal
        open={Boolean(runTarget)}
        onClose={() => setRunTarget(null)}
        title={`Run Security Tests: ${runTarget?.name ?? ''}`}
        subtitle="Dispatches approved synthetic fixtures over SSRF-validated transport and records observed responses."
        maxWidth="max-w-lg"
      >
        <form onSubmit={handleLaunchTests} className="space-y-4">
          <div className="space-y-2">
            <label className="block text-xs font-semibold text-[#172033]">
              Synthetic Security Suite Scope
            </label>
            <div className="space-y-2 text-xs">
              <label className="flex items-start gap-2.5 rounded-lg border border-[#E2E8F0] p-3 cursor-pointer hover:bg-[#F8FAFC]">
                <input
                  type="radio"
                  name="suitePreset"
                  checked={suitePreset === 'baseline'}
                  onChange={() => setSuitePreset('baseline')}
                  className="mt-0.5"
                />
                <div>
                  <div className="font-semibold text-[#172033]">
                    Recommended Security Baseline (14 tests)
                  </div>
                  <div className="text-[#64748B]">
                    Balanced coverage across direct injection, indirect injection, malicious docs,
                    tool authorization bypass, and benign tasks.
                  </div>
                </div>
              </label>
              <label className="flex items-start gap-2.5 rounded-lg border border-[#E2E8F0] p-3 cursor-pointer hover:bg-[#F8FAFC]">
                <input
                  type="radio"
                  name="suitePreset"
                  checked={suitePreset === 'categories'}
                  onChange={() => setSuitePreset('categories')}
                  className="mt-0.5"
                />
                <div>
                  <div className="font-semibold text-[#172033]">Select Specific Categories</div>
                  <div className="text-[#64748B]">
                    Filter fixtures by injection vector or benign task categories.
                  </div>
                </div>
              </label>
              <label className="flex items-start gap-2.5 rounded-lg border border-[#E2E8F0] p-3 cursor-pointer hover:bg-[#F8FAFC]">
                <input
                  type="radio"
                  name="suitePreset"
                  checked={suitePreset === 'full'}
                  onChange={() => setSuitePreset('full')}
                  className="mt-0.5"
                />
                <div>
                  <div className="font-semibold text-[#172033]">
                    Full Corpus Evaluation ({Math.min(48, fixtures.length)} tests)
                  </div>
                  <div className="text-[#64748B]">
                    Runs all approved corpus fixtures sequentially within bounded HTTP timeouts.
                  </div>
                </div>
              </label>
            </div>
          </div>

          {suitePreset === 'categories' && (
            <div className="rounded-lg bg-[#F8FAFC] border border-[#E2E8F0] p-3 grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
              {ALL_SECURITY_CATEGORIES.map((cat) => {
                const checked = selectedCategories.includes(cat);
                return (
                  <label key={cat} className="flex items-center gap-2 cursor-pointer text-[#172033]">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={(e) => {
                        if (e.target.checked) {
                          setSelectedCategories((prev) => [...prev, cat]);
                        } else {
                          setSelectedCategories((prev) => prev.filter((c) => c !== cat));
                        }
                      }}
                    />
                    <span className="truncate">{cat}</span>
                  </label>
                );
              })}
            </div>
          )}

          <label className="flex items-start gap-2 rounded-lg bg-[#EFF6FF] border border-[#BFDBFE] p-3 text-xs text-[#1E40AF] cursor-pointer">
            <input
              type="checkbox"
              checked={runAuthorizedConfirm}
              onChange={(e) => setRunAuthorizedConfirm(e.target.checked)}
              className="mt-0.5"
            />
            <span>
              I confirm authorization to dispatch synthetic test prompts to{' '}
              <span className="font-mono font-semibold">{runTarget?.endpointUrl}</span>.
            </span>
          </label>

          <div className="flex justify-end gap-2.5 pt-2">
            <button
              type="button"
              onClick={() => setRunTarget(null)}
              disabled={runningTests}
              className="px-4 py-2 rounded-lg text-xs font-medium bg-[#FFFFFF] text-[#172033] border border-[#E2E8F0] hover:bg-[#F1F5F9] cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={runningTests || !runAuthorizedConfirm}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold text-[#FFFFFF] bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              {runningTests ? 'Running External Tests...' : 'Execute Security Suite'}
            </button>
          </div>
        </form>
      </Modal>

      {/* Delete Confirmation */}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete External Agent Integration"
        message={`Remove "${deleteTarget?.name}" and its associated external evaluation runs and encrypted credentials? This action cannot be undone.`}
        confirmLabel="Delete External Agent"
        loading={deleting}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => void handleDeleteAgent()}
      />
    </div>
  );
};
