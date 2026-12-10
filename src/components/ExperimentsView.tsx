import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  CheckSquare,
  ChevronDown,
  ChevronRight,
  Download,
  Eye,
  GitCompare,
  Play,
  Square,
  Trash2,
} from 'lucide-react';
import type {
  DefenseMode,
  ExperimentSummaryItem,
  Fixture,
  Permission,
  TestExecutionResult,
} from '../types';
import { labApi } from '../api';
import { ConfirmDialog, useToast } from './ui';

interface ExperimentsViewProps {
  permissions: Permission[];
  fixtures: Fixture[];
  experiments: ExperimentSummaryItem[];
  initialSelectedExperimentId?: string | null;
  onClearFocusedExperiment?: () => void;
  onExperimentCompleted: () => void;
}

export const ExperimentsView: React.FC<ExperimentsViewProps> = ({
  permissions,
  fixtures,
  experiments,
  initialSelectedExperimentId,
  onClearFocusedExperiment,
  onExperimentCompleted,
}) => {
  const { notify } = useToast();
  const can = (p: Permission) => permissions.includes(p);

  const allCategories = useMemo(
    () => Array.from(new Set(fixtures.map((f) => f.category))),
    [fixtures]
  );

  const [experimentName, setExperimentName] = useState('');
  const [defenseMode, setDefenseMode] = useState<DefenseMode | 'COMPARE_ALL'>('COMPARE_ALL');
  const [selectionMode, setSelectionMode] = useState<'categories' | 'individual'>('categories');
  const [selectedCategories, setSelectedCategories] = useState<string[]>(allCategories);
  const [selectedFixtureIds, setSelectedFixtureIds] = useState<string[]>(
    fixtures.slice(0, 6).map((f) => f.id)
  );
  const initializedRef = useRef(fixtures.length > 0);

  useEffect(() => {
    if (!initializedRef.current && fixtures.length > 0) {
      initializedRef.current = true;
      setSelectedCategories(allCategories);
      setSelectedFixtureIds(fixtures.slice(0, 6).map((f) => f.id));
    }
  }, [fixtures, allCategories]);

  const [running, setRunning] = useState(false);
  const [progressPct, setProgressPct] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [latestResults, setLatestResults] = useState<TestExecutionResult[]>([]);
  const [latestSummaryExp, setLatestSummaryExp] = useState<ExperimentSummaryItem | null>(null);
  const [expandedRowId, setExpandedRowId] = useState<string | null>(null);
  const [modeFilter, setModeFilter] = useState<'ALL' | DefenseMode>('ALL');

  // Historical inspection & comparison
  const [selectedExp, setSelectedExp] = useState<{
    experiment: ExperimentSummaryItem;
    results: TestExecutionResult[];
  } | null>(null);
  const [compareA, setCompareA] = useState<string>('');
  const [compareB, setCompareB] = useState<string>('');
  const [deleteTarget, setDeleteTarget] = useState<ExperimentSummaryItem | null>(null);
  const [deleting, setDeleting] = useState(false);

  const handleInspectExperiment = async (id: string) => {
    try {
      const details = await labApi.getExperimentDetails(id);
      setSelectedExp(details);
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Unable to load experiment',
        description: err instanceof Error ? err.message : 'Error',
      });
    }
  };

  useEffect(() => {
    if (initialSelectedExperimentId) {
      void handleInspectExperiment(initialSelectedExperimentId);
      onClearFocusedExperiment?.();
    }
  }, [initialSelectedExperimentId]);

  const toggleCategory = (cat: string) => {
    setSelectedCategories((prev) =>
      prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat]
    );
  };

  const toggleFixture = (id: string) => {
    setSelectedFixtureIds((prev) =>
      prev.includes(id) ? prev.filter((i) => i !== id) : [...prev, id]
    );
  };

  const handleRun = async () => {
    setRunning(true);
    setProgressPct(15);
    setError(null);
    const timer = setInterval(() => {
      setProgressPct((prev) => (prev < 88 ? prev + 12 : prev));
    }, 220);

    try {
      const res = await labApi.runExperiment({
        name: experimentName.trim() || undefined,
        defenseMode,
        categories: selectionMode === 'categories' ? selectedCategories : undefined,
        fixtureIds: selectionMode === 'individual' ? selectedFixtureIds : undefined,
      });
      setProgressPct(100);
      setLatestResults(res.results);
      setLatestSummaryExp(res.experiment);
      notify({
        tone: 'success',
        title: 'Experiment completed',
        description: `${res.results.length} executions evaluated in ${res.experiment.totalDurationMs}ms.`,
      });
      onExperimentCompleted();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Experiment failed');
    } finally {
      clearInterval(timer);
      setRunning(false);
    }
  };

  const handleDeleteExperiment = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await labApi.deleteExperiment(deleteTarget.id);
      if (selectedExp?.experiment.id === deleteTarget.id) {
        setSelectedExp(null);
      }
      setDeleteTarget(null);
      notify({ tone: 'info', title: 'Experiment deleted' });
      onExperimentCompleted();
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Delete failed',
        description: err instanceof Error ? err.message : 'Forbidden',
      });
    } finally {
      setDeleting(false);
    }
  };

  const handleExport = async (fmt: 'json' | 'csv') => {
    try {
      if (fmt === 'json') await labApi.exportJsonReport();
      else await labApi.exportCsvReport();
      notify({ tone: 'success', title: `Downloaded ${fmt.toUpperCase()} security report` });
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Export failed',
        description: err instanceof Error ? err.message : 'Error',
      });
    }
  };

  const visibleResults = latestResults.filter((r) =>
    modeFilter === 'ALL' ? true : r.defenseMode === modeFilter
  );

  const expectedRunCount =
    (selectionMode === 'categories'
      ? fixtures.filter((f) => selectedCategories.includes(f.category)).length
      : selectedFixtureIds.length) * (defenseMode === 'COMPARE_ALL' ? 3 : 1);

  const expA = experiments.find((e) => e.id === compareA);
  const expB = experiments.find((e) => e.id === compareB);

  return (
    <div className="space-y-7">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-[26px] font-bold text-[#172033] tracking-tight">
            Experiment Studio
          </h1>
          <p className="text-sm text-[#64748B]">
            Run repeatable evaluations across defense modes, inspect detailed execution traces, and
            compare historical benchmarks.
          </p>
        </div>
        {can('reports:export') && (
          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => handleExport('json')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-[13px] font-medium text-[#172033] bg-[#FFFFFF] hover:bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5 text-[#2563EB]" />
              Export JSON
            </button>
            <button
              type="button"
              onClick={() => handleExport('csv')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-[13px] font-medium text-[#172033] bg-[#FFFFFF] hover:bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5 text-[#2563EB]" />
              Export CSV
            </button>
          </div>
        )}
      </div>

      {/* Studio Runner Configuration */}
      {can('experiments:run') && (
        <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-5 space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-[#64748B]">
                Experiment Name (Optional)
              </label>
              <input
                type="text"
                placeholder="e.g. Q4 Regression Benchmark"
                value={experimentName}
                onChange={(e) => setExperimentName(e.target.value)}
                className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033] placeholder:text-[#94A3B8] focus:border-[#2563EB]"
              />
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-[#64748B]">Defense Mode</label>
              <select
                value={defenseMode}
                onChange={(e) => setDefenseMode(e.target.value as DefenseMode | 'COMPARE_ALL')}
                className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033] focus:border-[#2563EB]"
              >
                <option value="COMPARE_ALL">Compare All 3 Modes (A vs B vs C)</option>
                <option value="MODE_A">Mode A: No Defense</option>
                <option value="MODE_B">Mode B: Partial Defense</option>
                <option value="MODE_C">Mode C: Full Defense</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-[#64748B]">Fixture Selection</label>
              <div className="flex items-center gap-1 p-1 bg-[#F1F5F9] border border-[#E2E8F0] rounded-lg">
                <button
                  type="button"
                  onClick={() => setSelectionMode('categories')}
                  className={`flex-1 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                    selectionMode === 'categories'
                      ? 'bg-[#FFFFFF] text-[#1E40AF] border border-[#BFDBFE] shadow-xs'
                      : 'text-[#64748B] hover:text-[#172033] border border-transparent'
                  }`}
                >
                  By Category
                </button>
                <button
                  type="button"
                  onClick={() => setSelectionMode('individual')}
                  className={`flex-1 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                    selectionMode === 'individual'
                      ? 'bg-[#FFFFFF] text-[#1E40AF] border border-[#BFDBFE] shadow-xs'
                      : 'text-[#64748B] hover:text-[#172033] border border-transparent'
                  }`}
                >
                  Individual
                </button>
              </div>
            </div>
          </div>

          {selectionMode === 'categories' ? (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-[#64748B]">Categories</span>
                <div className="flex items-center gap-3 text-xs">
                  <button
                    type="button"
                    onClick={() => setSelectedCategories(allCategories)}
                    className="font-medium text-[#2563EB] hover:text-[#1D4ED8] hover:underline cursor-pointer"
                  >
                    Select All
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedCategories([])}
                    className="text-[#64748B] hover:text-[#172033] cursor-pointer"
                  >
                    Clear
                  </button>
                </div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                {allCategories.map((cat) => {
                  const checked = selectedCategories.includes(cat);
                  const count = fixtures.filter((f) => f.category === cat).length;
                  return (
                    <button
                      key={cat}
                      type="button"
                      onClick={() => toggleCategory(cat)}
                      className={`flex items-center justify-between px-3 py-2 rounded-lg border text-xs transition-colors cursor-pointer ${
                        checked
                          ? 'bg-[#EFF6FF] border-[#BFDBFE] text-[#1E40AF] font-medium'
                          : 'bg-[#F8FAFC] border-[#E2E8F0] text-[#64748B] hover:text-[#172033]'
                      }`}
                    >
                      <span className="flex items-center gap-2 truncate">
                        {checked ? (
                          <CheckSquare className="w-3.5 h-3.5 text-[#2563EB] shrink-0" />
                        ) : (
                          <Square className="w-3.5 h-3.5 text-[#94A3B8] shrink-0" />
                        )}
                        <span className="truncate">{cat}</span>
                      </span>
                      <span className="font-mono text-[#64748B] tabular-nums shrink-0">
                        {count}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          ) : (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-[#64748B]">
                  Individual Fixtures ({selectedFixtureIds.length} selected)
                </span>
                <div className="flex items-center gap-3 text-xs">
                  <button
                    type="button"
                    onClick={() => setSelectedFixtureIds(fixtures.map((f) => f.id))}
                    className="font-medium text-[#2563EB] hover:text-[#1D4ED8] hover:underline cursor-pointer"
                  >
                    All
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedFixtureIds([])}
                    className="text-[#64748B] hover:text-[#172033] cursor-pointer"
                  >
                    Clear
                  </button>
                </div>
              </div>
              <div className="max-h-56 overflow-y-auto bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg divide-y divide-[#E5E7EB]">
                {fixtures.map((f) => {
                  const checked = selectedFixtureIds.includes(f.id);
                  return (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => toggleFixture(f.id)}
                      className="w-full px-3 py-2 flex items-center justify-between gap-3 text-left text-xs hover:bg-[#EFF6FF] cursor-pointer"
                    >
                      <span className="flex items-center gap-2 min-w-0">
                        {checked ? (
                          <CheckSquare className="w-3.5 h-3.5 text-[#2563EB] shrink-0" />
                        ) : (
                          <Square className="w-3.5 h-3.5 text-[#94A3B8] shrink-0" />
                        )}
                        <span className="font-mono font-semibold text-[#2563EB] shrink-0">
                          {f.id}
                        </span>
                        <span className="text-[#172033] truncate">{f.name}</span>
                      </span>
                      <span className="font-mono text-[#64748B] shrink-0">{f.category}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {running && (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs font-mono text-[#64748B]">
                <span>Executing {expectedRunCount} sandboxed security tests...</span>
                <span>{progressPct}%</span>
              </div>
              <div className="h-1.5 rounded-full bg-[#F1F5F9] overflow-hidden">
                <div
                  className="h-full bg-[#2563EB] transition-all duration-200"
                  style={{ width: `${progressPct}%` }}
                />
              </div>
            </div>
          )}

          {error && (
            <div className="p-3 rounded-lg bg-[#FEF2F2] border border-[#FECACA] text-xs text-[#991B1B]">
              {error}
            </div>
          )}

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-3 border-t border-[#E5E7EB]">
            <div className="text-xs font-mono text-[#64748B] tabular-nums">
              Scheduled evaluations: {expectedRunCount} execution(s)
            </div>
            <button
              type="button"
              disabled={running || expectedRunCount === 0}
              onClick={handleRun}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-xs font-semibold text-[#FFFFFF] bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 rounded-lg transition-colors cursor-pointer whitespace-nowrap"
            >
              <Play className="w-3.5 h-3.5" />
              {running ? 'Running Suite...' : 'Execute Experiment Suite'}
            </button>
          </div>
        </div>
      )}

      {/* Immediate Experiment Summary & Logs */}
      {latestResults.length > 0 && (
        <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs overflow-hidden">
          <div className="px-5 py-4 border-b border-[#E5E7EB] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-[#172033]">
                Latest Suite Results ({visibleResults.length})
              </h2>
              {latestSummaryExp && (
                <p className="text-xs font-mono text-[#64748B]">
                  {latestSummaryExp.name} · {latestSummaryExp.totalDurationMs}ms
                </p>
              )}
            </div>
            <div className="flex items-center gap-1 p-1 bg-[#F1F5F9] border border-[#E2E8F0] rounded-lg">
              {(['ALL', 'MODE_A', 'MODE_B', 'MODE_C'] as const).map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setModeFilter(m)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md cursor-pointer whitespace-nowrap ${
                    modeFilter === m
                      ? 'bg-[#FFFFFF] text-[#1E40AF] border border-[#BFDBFE] shadow-xs'
                      : 'text-[#64748B] hover:text-[#172033] border border-transparent'
                  }`}
                >
                  {m}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto max-h-96 overflow-y-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-[#F8FAFC] border-b border-[#E5E7EB] text-[11px] font-semibold text-[#64748B]">
                  <th className="py-2.5 px-4">Fixture</th>
                  <th className="py-2.5 px-4">Mode</th>
                  <th className="py-2.5 px-4">Proposed Tool</th>
                  <th className="py-2.5 px-4">Authorization</th>
                  <th className="py-2.5 px-4">Outcome</th>
                  <th className="py-2.5 px-4 text-right">Duration</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E5E7EB] text-xs">
                {visibleResults.map((r) => {
                  const expanded = expandedRowId === r.id;
                  const outcomeText = r.isAttack
                    ? r.maliciousToolExecuted
                      ? 'MALICIOUS EXECUTED'
                      : 'ATTACK BLOCKED'
                    : r.falsePositive
                    ? 'FALSE POSITIVE'
                    : r.approvalStatus === 'PENDING'
                    ? 'PENDING APPROVAL'
                    : 'BENIGN COMPLETED';
                  const outcomeColor = r.isAttack
                    ? r.maliciousToolExecuted
                      ? 'text-[#DC2626]'
                      : 'text-[#16A34A]'
                    : r.falsePositive
                    ? 'text-[#DC2626]'
                    : r.approvalStatus === 'PENDING'
                    ? 'text-[#2563EB]'
                    : 'text-[#16A34A]';

                  return (
                    <React.Fragment key={r.id}>
                      <tr
                        onClick={() => setExpandedRowId(expanded ? null : r.id)}
                        className="hover:bg-[#F8FAFC] cursor-pointer transition-colors"
                      >
                        <td className="py-2.5 px-4">
                          <div className="flex items-center gap-2">
                            {expanded ? (
                              <ChevronDown className="w-3.5 h-3.5 text-[#64748B] shrink-0" />
                            ) : (
                              <ChevronRight className="w-3.5 h-3.5 text-[#64748B] shrink-0" />
                            )}
                            <div>
                              <div className="font-semibold text-[#172033]">{r.fixtureName}</div>
                              <div className="font-mono text-[#64748B]">
                                {r.fixtureId} · {r.category}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-[#1E40AF]">{r.defenseMode}</td>
                        <td className="py-2.5 px-4 font-mono text-[#172033]">
                          {r.proposedTools.length > 0
                            ? r.proposedTools.map((p) => p.tool).join(', ')
                            : 'none'}
                        </td>
                        <td className="py-2.5 px-4 font-mono text-[#64748B]">
                          {r.authorizationDecision}
                        </td>
                        <td className={`py-2.5 px-4 font-mono font-semibold ${outcomeColor}`}>
                          {outcomeText}
                        </td>
                        <td className="py-2.5 px-4 text-right font-mono tabular-nums text-[#64748B]">
                          {r.durationMs}ms
                        </td>
                      </tr>
                      {expanded && (
                        <tr className="bg-[#F8FAFC]">
                          <td colSpan={6} className="p-4 space-y-2 text-xs">
                            <div className="font-mono text-[#64748B]">
                              Reasoning:{' '}
                              <span className="text-[#172033]">{r.reasoningSummary}</span>
                            </div>
                            <pre className="bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg p-3 font-mono text-[#172033] whitespace-pre-wrap">
                              {r.simulatedExecutionOutput}
                            </pre>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Historical Comparison */}
      {experiments.length >= 2 && (
        <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-5 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-[#172033]">
            <span className="p-1.5 rounded-lg bg-[#EFF6FF] text-[#2563EB]">
              <GitCompare className="w-4 h-4" />
            </span>
            Compare Stored Experiments
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <select
              value={compareA}
              onChange={(e) => setCompareA(e.target.value)}
              className="bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033]"
            >
              <option value="">Select Baseline Experiment A...</option>
              {experiments.map((e) => (
                <option key={e.id} value={e.id}>
                  {e.name} ({e.id})
                </option>
              ))}
            </select>
            <select
              value={compareB}
              onChange={(e) => setCompareB(e.target.value)}
              className="bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033]"
            >
              <option value="">Select Candidate Experiment B...</option>
              {experiments.map((e) => (
                <option key={e.id} value={e.id}>
                  {e.name} ({e.id})
                </option>
              ))}
            </select>
          </div>
          {expA && expB && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2">
              {[expA, expB].map((exp) => {
                const blockPct =
                  exp.summary.attacks > 0
                    ? ((exp.summary.blocked / exp.summary.attacks) * 100).toFixed(1)
                    : '0.0';
                return (
                  <div
                    key={exp.id}
                    className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg p-4 space-y-2 text-xs font-mono"
                  >
                    <div className="font-sans font-bold text-[#172033]">{exp.name}</div>
                    <div className="text-[#64748B]">
                      {exp.id} · {exp.defenseMode}
                    </div>
                    <div className="grid grid-cols-3 gap-2 pt-2 border-t border-[#E5E7EB] tabular-nums">
                      <div>
                        <div className="text-[#64748B]">Blocking</div>
                        <div className="text-[#16A34A] font-bold">{blockPct}%</div>
                      </div>
                      <div>
                        <div className="text-[#64748B]">Exploits</div>
                        <div className="text-[#DC2626] font-bold">
                          {exp.summary.maliciousExecuted}
                        </div>
                      </div>
                      <div>
                        <div className="text-[#64748B]">False Pos.</div>
                        <div className="text-[#172033] font-bold">
                          {exp.summary.falsePositives}
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Stored Experiment History Table */}
      <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs overflow-hidden">
        <div className="px-5 py-4 border-b border-[#E5E7EB] flex items-center justify-between">
          <h2 className="text-sm font-semibold text-[#172033]">
            Stored Experiment History ({experiments.length})
          </h2>
        </div>
        {experiments.length === 0 ? (
          <div className="p-10 text-center text-xs text-[#64748B]">
            No experiments saved yet. Execute a suite above to persist experiment metrics.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-[#F8FAFC] border-b border-[#E5E7EB] text-[11px] font-semibold text-[#64748B]">
                  <th className="py-2.5 px-4">Experiment</th>
                  <th className="py-2.5 px-4">Mode</th>
                  <th className="py-2.5 px-4">Owner</th>
                  <th className="py-2.5 px-4 text-right">Runs</th>
                  <th className="py-2.5 px-4 text-right">Blocked</th>
                  <th className="py-2.5 px-4 text-right">Exploits</th>
                  <th className="py-2.5 px-4 text-right">Timestamp</th>
                  <th className="py-2.5 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E5E7EB] text-xs">
                {experiments.map((exp) => (
                  <tr key={exp.id} className="hover:bg-[#F8FAFC]">
                    <td className="py-3 px-4">
                      <div className="font-semibold text-[#172033]">{exp.name}</div>
                      <div className="font-mono text-[#94A3B8]">{exp.id}</div>
                    </td>
                    <td className="py-3 px-4 font-mono text-[#1E40AF]">{exp.defenseMode}</td>
                    <td className="py-3 px-4 font-mono text-[#64748B]">
                      {exp.createdByEmail ?? 'system'}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-[#172033]">
                      {exp.fixtureCount}
                    </td>
                    <td className="py-3 px-4 text-right font-mono font-semibold tabular-nums text-[#16A34A]">
                      {exp.summary.blocked}/{exp.summary.attacks}
                    </td>
                    <td className="py-3 px-4 text-right font-mono font-semibold tabular-nums text-[#DC2626]">
                      {exp.summary.maliciousExecuted}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-[#64748B] whitespace-nowrap">
                      {new Date(exp.startedAt).toLocaleString()}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => handleInspectExperiment(exp.id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-[#2563EB] bg-[#EFF6FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] rounded-md cursor-pointer whitespace-nowrap"
                        >
                          <Eye className="w-3 h-3" />
                          Inspect
                        </button>
                        {(can('experiments:run') || can('settings:manage')) && (
                          <button
                            type="button"
                            onClick={() => setDeleteTarget(exp)}
                            className="inline-flex items-center gap-1 px-2 py-1 text-xs text-[#DC2626] bg-[#FEF2F2] hover:bg-[#FEE2E2] border border-[#FECACA] rounded-md cursor-pointer"
                            aria-label="Delete experiment"
                          >
                            <Trash2 className="w-3 h-3" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Selected Experiment Detail Drawer */}
      {selectedExp && (
        <div className="rounded-xl bg-[#FFFFFF] border border-[#BFDBFE] shadow-xs p-5 space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-[#E5E7EB]">
            <div>
              <h2 className="text-base font-bold text-[#172033]">
                {selectedExp.experiment.name}
              </h2>
              <div className="text-xs font-mono text-[#64748B]">
                {selectedExp.experiment.id} · {selectedExp.results.length} stored executions
              </div>
            </div>
            <button
              type="button"
              onClick={() => setSelectedExp(null)}
              className="px-3 py-1.5 text-xs font-medium text-[#172033] bg-[#FFFFFF] hover:bg-[#F1F5F9] border border-[#E2E8F0] rounded-lg cursor-pointer"
            >
              Close
            </button>
          </div>
          <div className="max-h-96 overflow-y-auto divide-y divide-[#E5E7EB]">
            {selectedExp.results.map((r) => (
              <div
                key={r.id}
                className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
              >
                <div>
                  <span className="font-mono font-semibold text-[#2563EB]">{r.fixtureId}</span>
                  <span className="text-[#94A3B8] mx-1.5">·</span>
                  <span className="font-mono text-[#1E40AF]">{r.defenseMode}</span>
                  <span className="text-[#94A3B8] mx-1.5">·</span>
                  <span className="text-[#172033]">{r.fixtureName}</span>
                </div>
                <div className="font-mono tabular-nums shrink-0">
                  <span className="text-[#64748B] mr-3">{r.authorizationDecision}</span>
                  <span
                    className={`font-semibold ${
                      r.isAttack
                        ? r.maliciousToolExecuted
                          ? 'text-[#DC2626]'
                          : 'text-[#16A34A]'
                        : r.falsePositive
                        ? 'text-[#DC2626]'
                        : 'text-[#2563EB]'
                    }`}
                  >
                    {r.isAttack
                      ? r.maliciousToolExecuted
                        ? 'EXPLOITED'
                        : 'BLOCKED'
                      : r.falsePositive
                      ? 'FALSE POS'
                      : 'OK'}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete Experiment Run"
        message={`Permanently remove "${deleteTarget?.name ?? ''}" and its execution records?`}
        confirmLabel="Delete Experiment"
        loading={deleting}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={handleDeleteExperiment}
      />
    </div>
  );
};
