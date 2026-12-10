import React, { useEffect, useState } from 'react';
import {
  Activity,
  ExternalLink,
  KeyRound,
  Save,
  Shield,
  Trash2,
  User,
} from 'lucide-react';
import type {
  DefenseMode,
  EngineMode,
  ExternalAgentPolicy,
  LabSettings,
  Permission,
  SystemHealthInfo,
  UserAccount,
} from '../types';
import { ROLE_LABELS } from '../types';
import { labApi } from '../api';
import { ConfirmDialog, useToast } from './ui';

interface SettingsViewProps {
  user: UserAccount;
  permissions: Permission[];
  settings: LabSettings | null;
  geminiConfigured: boolean;
  onUserUpdated: (user: UserAccount) => void;
  onSaved: (settings: LabSettings) => void;
  onHistoryCleared: () => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  user,
  permissions,
  settings,
  geminiConfigured,
  onUserUpdated,
  onSaved,
  onHistoryCleared,
}) => {
  const { notify } = useToast();
  const can = (p: Permission) => permissions.includes(p);

  // Profile & Password State (all authenticated roles)
  const [profileName, setProfileName] = useState(user.name);
  const [savingProfile, setSavingProfile] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [changingPw, setChangingPw] = useState(false);

  // Admin Platform Settings State
  const defaultPolicy: ExternalAgentPolicy = {
    allowedEndpointHosts: [],
    allowPrivateEndpoints: false,
    allowHttpEndpoints: false,
    defaultTimeoutMs: 8000,
    maxRequestBytes: 65536,
    maxResponseBytes: 262144,
  };
  const [form, setForm] = useState<LabSettings>(
    settings ?? {
      engineMode: 'auto',
      defaultDefenseMode: 'MODE_C',
      allowlistedReadTools: ['search_documents', 'read_file'],
      sensitiveToolsRequiringApproval: ['send_fake_email', 'access_fake_secret', 'delete_fake_record'],
      maxUploadBytes: 65536,
      strictModeCBlockUntrustedSensitive: true,
      sessionTtlHours: 24,
      requireStrongPasswords: true,
      organizationName: 'SentinelLab Enterprise Workspace',
      externalAgentPolicy: defaultPolicy,
    }
  );
  const [allowedHostsText, setAllowedHostsText] = useState(
    (settings?.externalAgentPolicy?.allowedEndpointHosts ?? []).join(', ')
  );
  const [savingSettings, setSavingSettings] = useState(false);
  const [health, setHealth] = useState<SystemHealthInfo | null>(null);
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);
  const [clearing, setClearing] = useState(false);

  useEffect(() => {
    setProfileName(user.name);
  }, [user.name]);

  useEffect(() => {
    if (settings) {
      setForm(settings);
      setAllowedHostsText((settings.externalAgentPolicy?.allowedEndpointHosts ?? []).join(', '));
    }
  }, [settings]);

  useEffect(() => {
    if (can('system_health:view')) {
      labApi
        .getSystemHealth()
        .then(setHealth)
        .catch(() => {});
    }
  }, [permissions]);

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingProfile(true);
    try {
      const res = await labApi.updateProfile(profileName);
      onUserUpdated(res.user);
      notify({ tone: 'success', title: 'Profile updated' });
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Profile update failed',
        description: err instanceof Error ? err.message : 'Error',
      });
    } finally {
      setSavingProfile(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setChangingPw(true);
    try {
      await labApi.changePassword(currentPassword, newPassword);
      setCurrentPassword('');
      setNewPassword('');
      notify({ tone: 'success', title: 'Password updated securely' });
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Password change failed',
        description: err instanceof Error ? err.message : 'Error',
      });
    } finally {
      setChangingPw(false);
    }
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingSettings(true);
    try {
      const parsedHosts = allowedHostsText
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const payload: LabSettings = {
        ...form,
        externalAgentPolicy: {
          ...defaultPolicy,
          ...(form.externalAgentPolicy ?? {}),
          allowedEndpointHosts: parsedHosts,
        },
      };
      const res = await labApi.saveSettings(payload);
      onSaved(res.settings);
      notify({ tone: 'success', title: 'Platform configuration saved' });
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Failed to save configuration',
        description: err instanceof Error ? err.message : 'Error',
      });
    } finally {
      setSavingSettings(false);
    }
  };

  const handleClearHistory = async () => {
    setClearing(true);
    try {
      await labApi.clearAllHistory();
      setConfirmClearOpen(false);
      notify({ tone: 'info', title: 'All experiment history and sandbox state reset' });
      onHistoryCleared();
    } catch (err) {
      notify({
        tone: 'error',
        title: 'Reset failed',
        description: err instanceof Error ? err.message : 'Error',
      });
    } finally {
      setClearing(false);
    }
  };

  return (
    <div className="space-y-7">
      <div className="space-y-1">
        <h1 className="text-2xl sm:text-[26px] font-bold text-[#172033] tracking-tight">Settings</h1>
        <p className="text-sm text-[#64748B]">
          Manage your profile and credentials
          {can('settings:manage')
            ? ', plus global authentication, API engine, and data retention controls.'
            : '.'}
        </p>
      </div>

      {/* Personal Profile & Password Rotation */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <form
          onSubmit={handleSaveProfile}
          className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-5 space-y-4"
        >
          <div className="flex items-center gap-2 text-sm font-semibold text-[#172033]">
            <span className="p-1.5 rounded-lg bg-[#EFF6FF] text-[#2563EB]">
              <User className="w-4 h-4" />
            </span>
            Account Profile
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div>
              <span className="block font-medium text-[#64748B] mb-1">Work Email</span>
              <div className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg px-3 py-2 font-mono text-[#64748B]">
                {user.email}
              </div>
            </div>
            <div>
              <span className="block font-medium text-[#64748B] mb-1">Assigned Role</span>
              <div className="bg-[#EFF6FF] border border-[#BFDBFE] rounded-lg px-3 py-2 font-mono font-semibold text-[#1E40AF]">
                {ROLE_LABELS[user.role]}
              </div>
            </div>
          </div>
          <div>
            <label className="block text-xs font-medium text-[#172033] mb-1">Display Name</label>
            <input
              type="text"
              required
              value={profileName}
              onChange={(e) => setProfileName(e.target.value)}
              className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033]"
            />
          </div>
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={savingProfile}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#FFFFFF] bg-[#2563EB] hover:bg-[#1D4ED8] rounded-lg cursor-pointer whitespace-nowrap"
            >
              <Save className="w-3.5 h-3.5" />
              {savingProfile ? 'Saving...' : 'Update Profile'}
            </button>
          </div>
        </form>

        <form
          onSubmit={handleChangePassword}
          className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-5 space-y-4"
        >
          <div className="flex items-center gap-2 text-sm font-semibold text-[#172033]">
            <span className="p-1.5 rounded-lg bg-[#EFF6FF] text-[#2563EB]">
              <KeyRound className="w-4 h-4" />
            </span>
            Rotate Password
          </div>
          <div>
            <label className="block text-xs font-medium text-[#172033] mb-1">
              Current Password
            </label>
            <input
              type="password"
              required
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033]"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-[#172033] mb-1">New Password</label>
            <input
              type="password"
              required
              placeholder="Min 8 chars, upper, lower, numeric"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033]"
            />
          </div>
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={changingPw}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-[#172033] bg-[#FFFFFF] hover:bg-[#F1F5F9] border border-[#E2E8F0] rounded-lg cursor-pointer whitespace-nowrap"
            >
              {changingPw ? 'Updating...' : 'Change Password'}
            </button>
          </div>
        </form>
      </div>

      {/* Admin-only Platform Settings, System Health & Data Management */}
      {can('settings:manage') && (
        <>
          <form
            onSubmit={handleSaveSettings}
            className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-5 space-y-5"
          >
            <div className="flex items-center gap-2 text-sm font-semibold text-[#172033]">
              <span className="p-1.5 rounded-lg bg-[#EFF6FF] text-[#2563EB]">
                <Shield className="w-4 h-4" />
              </span>
              Workspace Preferences & Authentication Policy
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div>
                <label className="block text-xs font-medium text-[#64748B] mb-1">
                  Organization Name
                </label>
                <input
                  type="text"
                  value={form.organizationName ?? 'SentinelLab Enterprise Workspace'}
                  onChange={(e) => setForm({ ...form, organizationName: e.target.value })}
                  className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-[#64748B] mb-1">
                  Session TTL (Hours)
                </label>
                <input
                  type="number"
                  min={1}
                  max={168}
                  value={form.sessionTtlHours ?? 24}
                  onChange={(e) => setForm({ ...form, sessionTtlHours: Number(e.target.value) })}
                  className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs font-mono text-[#172033]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-[#64748B] mb-1">
                  Max Upload Size (Bytes)
                </label>
                <input
                  type="number"
                  min={1024}
                  max={262144}
                  step={1024}
                  value={form.maxUploadBytes}
                  onChange={(e) => setForm({ ...form, maxUploadBytes: Number(e.target.value) })}
                  className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs font-mono text-[#172033]"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-[#64748B] mb-1">
                  Default Evaluation Engine
                </label>
                <select
                  value={form.engineMode}
                  onChange={(e) => setForm({ ...form, engineMode: e.target.value as EngineMode })}
                  className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033]"
                >
                  <option value="auto">Auto (Gemini interactive, Deterministic batch)</option>
                  <option value="gemini" disabled={!geminiConfigured}>
                    Live Gemini API {geminiConfigured ? '' : '(No Key)'}
                  </option>
                  <option value="deterministic_mock">Deterministic Sandbox Engine Only</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-[#64748B] mb-1">
                  Default Defense Posture
                </label>
                <select
                  value={form.defaultDefenseMode}
                  onChange={(e) =>
                    setForm({ ...form, defaultDefenseMode: e.target.value as DefenseMode })
                  }
                  className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs text-[#172033]"
                >
                  <option value="MODE_A">Mode A: No Defense</option>
                  <option value="MODE_B">Mode B: Partial Defense</option>
                  <option value="MODE_C">Mode C: Full Defense</option>
                </select>
              </div>
            </div>

            <div className="border-t border-[#E5E7EB] pt-4 space-y-3">
              <div className="text-xs font-semibold text-[#172033]">
                External Agent Outbound & SSRF Security Policy
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-[#64748B] mb-1">
                    Allowed Endpoint Hosts (comma-separated, leave blank for SSRF-checked HTTPS)
                  </label>
                  <input
                    type="text"
                    value={allowedHostsText}
                    onChange={(e) => setAllowedHostsText(e.target.value)}
                    placeholder="e.g. agents.company.com, *.staging.internal"
                    className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs font-mono text-[#172033]"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-[#64748B] mb-1">
                    Default External Timeout (ms)
                  </label>
                  <input
                    type="number"
                    min={1000}
                    max={15000}
                    step={500}
                    value={form.externalAgentPolicy?.defaultTimeoutMs ?? 8000}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        externalAgentPolicy: {
                          ...defaultPolicy,
                          ...(form.externalAgentPolicy ?? {}),
                          defaultTimeoutMs: Number(e.target.value),
                        },
                      })
                    }
                    className="w-full bg-[#FFFFFF] border border-[#E2E8F0] rounded-lg px-3 py-2 text-xs font-mono text-[#172033]"
                  />
                </div>
              </div>
              <div className="flex flex-wrap gap-5 text-xs text-[#475569]">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={Boolean(form.externalAgentPolicy?.allowHttpEndpoints)}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        externalAgentPolicy: {
                          ...defaultPolicy,
                          ...(form.externalAgentPolicy ?? {}),
                          allowHttpEndpoints: e.target.checked,
                        },
                      })
                    }
                  />
                  Allow unencrypted HTTP endpoints (for staging testing only)
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={Boolean(form.externalAgentPolicy?.allowPrivateEndpoints)}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        externalAgentPolicy: {
                          ...defaultPolicy,
                          ...(form.externalAgentPolicy ?? {}),
                          allowPrivateEndpoints: e.target.checked,
                        },
                      })
                    }
                  />
                  Allow private/localhost IPs (cloud metadata 169.254.x.x remains permanently blocked)
                </label>
              </div>
            </div>

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={savingSettings}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#FFFFFF] bg-[#2563EB] hover:bg-[#1D4ED8] rounded-lg cursor-pointer whitespace-nowrap"
              >
                <Save className="w-3.5 h-3.5" />
                {savingSettings ? 'Saving...' : 'Save Workspace Settings'}
              </button>
            </div>
          </form>

          {/* System Health + API Docs + Data Management */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs p-5 space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2 text-sm font-semibold text-[#172033]">
                  <span className="p-1.5 rounded-lg bg-[#F0FDF4] text-[#16A34A]">
                    <Activity className="w-4 h-4" />
                  </span>
                  System Health & API Configuration
                </div>
                <a
                  href="/api/openapi.json"
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 text-xs font-medium text-[#2563EB] hover:text-[#1D4ED8] hover:underline"
                >
                  OpenAPI <ExternalLink className="w-3 h-3" />
                </a>
              </div>
              <div className="grid grid-cols-2 gap-2.5 text-xs font-mono">
                <div className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg p-3">
                  <div className="text-[#64748B]">Runtime</div>
                  <div className="text-[#172033] font-semibold mt-0.5">
                    {health?.runtime ?? 'express-sqlite-ts'}
                  </div>
                </div>
                <div className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg p-3">
                  <div className="text-[#64748B]">Gemini Key</div>
                  <div
                    className={`font-semibold mt-0.5 ${
                      geminiConfigured ? 'text-[#16A34A]' : 'text-[#64748B]'
                    }`}
                  >
                    {geminiConfigured ? 'Configured Server-Side' : 'Sandbox Fallback'}
                  </div>
                </div>
                <div className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg p-3">
                  <div className="text-[#64748B]">Active Accounts</div>
                  <div className="text-[#172033] font-semibold mt-0.5 tabular-nums">
                    {health?.activeUsers ?? 0} / {health?.usersTotal ?? 0}
                  </div>
                </div>
                <div className="bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg p-3">
                  <div className="text-[#64748B]">Memory / Uptime</div>
                  <div className="text-[#172033] font-semibold mt-0.5 tabular-nums">
                    {health?.memoryMb ?? 0} MB · {health?.uptimeSeconds ?? 0}s
                  </div>
                </div>
              </div>
              <p className="text-xs text-[#64748B]">
                Server secrets stay strictly in{' '}
                <code className="text-[#172033] font-semibold">process.env</code>. Standalone
                Python FastAPI + Pytest implementation lives under{' '}
                <code className="text-[#172033] font-semibold">/backend</code>.
              </p>
            </div>

            <div className="rounded-xl bg-[#FFFFFF] border border-[#FECACA] shadow-xs p-5 space-y-3 flex flex-col justify-between">
              <div className="space-y-1.5">
                <h2 className="text-sm font-semibold text-[#991B1B]">Data Management</h2>
                <p className="text-xs text-[#64748B] leading-relaxed">
                  Purge all persisted experiments, test results, and approval records while keeping
                  user accounts, RBAC assignments, custom corpus fixtures, and audit logs intact.
                </p>
              </div>
              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={() => setConfirmClearOpen(true)}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#FFFFFF] bg-[#DC2626] hover:bg-[#B91C1C] rounded-lg cursor-pointer whitespace-nowrap"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  Purge Experiment History
                </button>
              </div>
            </div>
          </div>
        </>
      )}

      <ConfirmDialog
        open={confirmClearOpen}
        title="Purge Stored Experiment History"
        message="This will permanently delete all experiments, test results, and pending approval records across the workspace and reset in-memory sandbox records. User accounts and audit logs remain preserved."
        confirmLabel="Purge Experiment History"
        loading={clearing}
        onCancel={() => setConfirmClearOpen(false)}
        onConfirm={handleClearHistory}
      />
    </div>
  );
};
