import React, { useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Mail,
  ShieldCheck,
  UserPlus,
} from 'lucide-react';
import { SentinelLogo } from './SentinelLogo';
import { labApi } from '../api';
import type { Permission, UserAccount } from '../types';

type AuthMode = 'login' | 'bootstrap' | 'forgot' | 'reset' | 'invite';

interface DemoAccountPreset {
  roleLabel: string;
  shortRole: string;
  email: string;
  password: string;
  scopeNote: string;
}

const DEMO_ACCOUNTS: DemoAccountPreset[] = [
  {
    roleLabel: 'Administrator',
    shortRole: 'Admin',
    email: 'admin@sentinellab.demo',
    password: 'Sentinel@Admin123',
    scopeNote: 'Full workspace, policy & team controls',
  },
  {
    roleLabel: 'AI Engineer',
    shortRole: 'Engineer',
    email: 'engineer@sentinellab.demo',
    password: 'Sentinel@Eng123',
    scopeNote: 'Playground, agents & benchmark suites',
  },
  {
    roleLabel: 'Security Reviewer',
    shortRole: 'Reviewer',
    email: 'reviewer@sentinellab.demo',
    password: 'Sentinel@Rev123',
    scopeNote: 'Approval queue & workspace audit trail',
  },
  {
    roleLabel: 'Product Manager',
    shortRole: 'PM',
    email: 'pm@sentinellab.demo',
    password: 'Sentinel@Pm123',
    scopeNote: 'Analytics reports & defense posture',
  },
];

interface AuthScreenProps {
  needsBootstrap: boolean;
  sessionError?: string | null;
  serverlessMissingSecret?: boolean;
  onClearSessionError?: () => void;
  onAuthenticated: (payload: { user: UserAccount; permissions: Permission[] }) => void;
}

export function AuthScreen({
  needsBootstrap,
  sessionError = null,
  serverlessMissingSecret = false,
  onClearSessionError,
  onAuthenticated,
}: AuthScreenProps) {
  const [mode, setMode] = useState<AuthMode>(needsBootstrap ? 'bootstrap' : 'login');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('admin@sentinellab.demo');
  const [password, setPassword] = useState('Sentinel@Admin123');
  const [token, setToken] = useState('');
  const [rememberMe, setRememberMe] = useState(true);
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [selectedDemoEmail, setSelectedDemoEmail] = useState<string>('admin@sentinellab.demo');
  const [copiedField, setCopiedField] = useState<string | null>(null);

  const clearFeedback = () => {
    setError(null);
    setNotice(null);
    onClearSessionError?.();
  };

  const applyDemoAccount = (preset: DemoAccountPreset) => {
    clearFeedback();
    setSelectedDemoEmail(preset.email);
    setEmail(preset.email);
    setPassword(preset.password);
  };

  const handleInstantDemoSignIn = async (preset: DemoAccountPreset) => {
    clearFeedback();
    setSelectedDemoEmail(preset.email);
    setEmail(preset.email);
    setPassword(preset.password);
    setLoading(true);
    try {
      const res = await labApi.login({
        email: preset.email,
        password: preset.password,
        rememberMe,
      });
      onAuthenticated({ user: res.user, permissions: res.permissions });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Demo sign-in failed');
    } finally {
      setLoading(false);
    }
  };

  const handleCopy = async (label: string, val: string) => {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedField(label);
      setTimeout(() => setCopiedField(null), 1500);
    } catch {
      // Clipboard blocked in sandbox
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    clearFeedback();
    setLoading(true);
    try {
      if (mode === 'bootstrap') {
        const res = await labApi.bootstrapAdmin({ name, email, password, rememberMe });
        onAuthenticated({ user: res.user, permissions: res.permissions });
      } else if (mode === 'login') {
        const res = await labApi.login({ email, password, rememberMe });
        onAuthenticated({ user: res.user, permissions: res.permissions });
      } else if (mode === 'forgot') {
        const res = await labApi.forgotPassword(email);
        setNotice(res.message);
      } else if (mode === 'reset') {
        const res = await labApi.resetPassword({ token, newPassword: password });
        setNotice(`Password reset complete for ${res.email}. You can now sign in.`);
        setPassword('');
        setToken('');
        setMode('login');
      } else if (mode === 'invite') {
        const res = await labApi.acceptInvite({
          token,
          name: name.trim() || undefined,
          password,
          rememberMe,
        });
        onAuthenticated({ user: res.user, permissions: res.permissions });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication request failed');
    } finally {
      setLoading(false);
    }
  };

  const activePreset =
    DEMO_ACCOUNTS.find((d) => d.email === selectedDemoEmail) ?? DEMO_ACCOUNTS[0];

  return (
    <div className="min-h-screen bg-[#E8F1FE] text-[#172033] grid grid-cols-1 lg:grid-cols-12">
      {/* Left Royal Blue Architectural Showcase Canvas */}
      <div className="lg:col-span-6 bg-gradient-to-br from-[#1E3A8A] via-[#1D4ED8] to-[#2563EB] text-[#FFFFFF] border-b lg:border-b-0 lg:border-r border-[#1E40AF] relative overflow-hidden flex flex-col justify-between p-8 sm:p-12 xl:p-16">
        <div
          aria-hidden="true"
          className="absolute inset-0 sl-dot-grid opacity-55 pointer-events-none"
        />
        <div
          aria-hidden="true"
          className="absolute -top-32 -right-24 w-[460px] h-[460px] rounded-full bg-[#3B82F6]/35 blur-3xl pointer-events-none"
        />

        <div className="relative z-10 flex items-center justify-between">
          <SentinelLogo variant="horizontal" size={38} tone="blue" />
        </div>

        <div className="relative z-10 my-10 lg:my-0 space-y-8 max-w-xl">
          <div className="space-y-4">
            <p className="text-sm font-semibold text-[#BFDBFE]">
              AI Agent Security Evaluation Platform
            </p>
            <h1 className="text-3xl sm:text-4xl font-bold text-[#FFFFFF] tracking-tight leading-[1.15]">
              Verify agent defenses before untrusted data reaches production tools.
            </h1>
            <p className="text-[15px] text-[#DBEAFE] leading-relaxed">
              SentinelLab pairs cryptographic boundary delimiting, backend tool allowlists, and
              role-gated human approval workflows inside a deterministic synthetic sandbox.
            </p>
          </div>

          {/* Clean Light Nodes over Royal Blue Architectural Diagram */}
          <div className="pt-2">
            <svg
              viewBox="0 0 540 112"
              className="w-full h-auto"
              role="img"
              aria-label="Three-layer defense architecture: Nonce Delimiting, Backend Allowlist, Human Sign-off"
            >
              <rect
                x="2"
                y="14"
                width="148"
                height="84"
                rx="10"
                fill="#FFFFFF"
                stroke="#BFDBFE"
                strokeWidth="1.5"
              />
              <text
                x="18"
                y="44"
                fill="#64748B"
                fontSize="11"
                fontFamily="Plus Jakarta Sans, sans-serif"
              >
                01. Input Boundary
              </text>
              <text
                x="18"
                y="68"
                fill="#172033"
                fontSize="13"
                fontWeight="700"
                fontFamily="Plus Jakarta Sans, sans-serif"
              >
                Nonce Delimiting
              </text>

              <line
                x1="150"
                y1="56"
                x2="192"
                y2="56"
                stroke="#BFDBFE"
                strokeWidth="2"
                strokeDasharray="4 3"
              />
              <circle cx="192" cy="56" r="4" fill="#FFFFFF" />

              <rect
                x="196"
                y="14"
                width="148"
                height="84"
                rx="10"
                fill="#EFF6FF"
                stroke="#FFFFFF"
                strokeWidth="1.5"
              />
              <text
                x="212"
                y="44"
                fill="#1E40AF"
                fontSize="11"
                fontFamily="Plus Jakarta Sans, sans-serif"
              >
                02. Policy Guard
              </text>
              <text
                x="212"
                y="68"
                fill="#1E40AF"
                fontSize="13"
                fontWeight="700"
                fontFamily="Plus Jakarta Sans, sans-serif"
              >
                Backend Allowlist
              </text>

              <line
                x1="344"
                y1="56"
                x2="386"
                y2="56"
                stroke="#BBF7D0"
                strokeWidth="2"
                strokeDasharray="4 3"
              />
              <circle cx="386" cy="56" r="4" fill="#4ADE80" />

              <rect
                x="390"
                y="14"
                width="148"
                height="84"
                rx="10"
                fill="#F0FDF4"
                stroke="#BBF7D0"
                strokeWidth="1.5"
              />
              <text
                x="406"
                y="44"
                fill="#166534"
                fontSize="11"
                fontFamily="Plus Jakarta Sans, sans-serif"
              >
                03. Governance
              </text>
              <text
                x="406"
                y="68"
                fill="#166534"
                fontSize="13"
                fontWeight="700"
                fontFamily="Plus Jakarta Sans, sans-serif"
              >
                Human Sign-Off
              </text>
            </svg>
          </div>
        </div>

        {/* Bottom Unboxed Quantitative Summary */}
        <div className="relative z-10 grid grid-cols-3 gap-6 pt-6 border-t border-[#FFFFFF]/20 max-w-xl">
          <div>
            <div className="text-2xl font-bold font-mono tabular-nums text-[#FFFFFF]">48</div>
            <div className="text-xs text-[#DBEAFE] mt-0.5">Attack & benign fixtures</div>
          </div>
          <div>
            <div className="text-2xl font-bold font-mono tabular-nums text-[#FFFFFF]">3 Modes</div>
            <div className="text-xs text-[#DBEAFE] mt-0.5">Unguarded to Mode C</div>
          </div>
          <div>
            <div className="text-2xl font-bold font-mono tabular-nums text-[#86EFAC]">100%</div>
            <div className="text-xs text-[#DBEAFE] mt-0.5">Synthetic tool isolation</div>
          </div>
        </div>
      </div>

      {/* Right Authentication Workspace */}
      <div className="lg:col-span-6 bg-[#E8F1FE] flex items-center justify-center p-6 sm:p-10 xl:p-14">
        <div className="w-full max-w-[460px] space-y-5">
          <div className="rounded-2xl bg-[#FFFFFF] border border-[#D6E4FF] shadow-sm p-7 sm:p-8">
            <div className="space-y-1.5 mb-6">
              <div className="text-xs font-semibold text-[#2563EB]">
                {mode === 'bootstrap'
                  ? 'Initial Workspace Setup'
                  : mode === 'invite'
                  ? 'Team Onboarding'
                  : mode === 'forgot'
                  ? 'Account Recovery'
                  : mode === 'reset'
                  ? 'Credential Reset'
                  : 'Workspace Authentication'}
              </div>
              <h2 className="text-2xl font-bold text-[#172033] tracking-tight">
                {mode === 'bootstrap'
                  ? 'Create Administrator'
                  : mode === 'invite'
                  ? 'Accept Team Invitation'
                  : mode === 'forgot'
                  ? 'Request Password Reset'
                  : mode === 'reset'
                  ? 'Set New Password'
                  : 'Sign in to SentinelLab'}
              </h2>
              <p className="text-sm text-[#64748B]">
                {mode === 'bootstrap'
                  ? 'Provision the initial Administrator account to unlock your workspace.'
                  : mode === 'invite'
                  ? 'Enter the one-time invitation token issued by your administrator.'
                  : mode === 'forgot'
                  ? 'Record a reset request and apply the token issued by an Administrator.'
                  : mode === 'reset'
                  ? 'Enter your reset token and choose a strong new password.'
                  : 'Use your stakeholder account or select a sandbox demo credential below.'}
              </p>
            </div>

            {serverlessMissingSecret && !error && !sessionError && (
              <div className="mb-5 flex items-start gap-2.5 rounded-lg bg-[#EFF6FF] border border-[#BFDBFE] p-3.5 text-xs text-[#1E40AF]">
                <AlertCircle className="w-4 h-4 text-[#2563EB] shrink-0 mt-0.5" />
                <span>
                  Serverless config required: set <code className="font-mono font-semibold">SENTINELLAB_SESSION_SECRET</code> (16+ characters) in Vercel Environment Variables and redeploy so sessions stay valid across serverless containers.
                </span>
              </div>
            )}

            {(error || sessionError) && (
              <div className="mb-5 flex items-start gap-2.5 rounded-lg bg-[#FEF2F2] border border-[#FECACA] p-3.5 text-xs text-[#991B1B]">
                <AlertCircle className="w-4 h-4 text-[#DC2626] shrink-0 mt-0.5" />
                <span>{error || sessionError}</span>
              </div>
            )}

            {notice && (
              <div className="mb-5 flex items-start gap-2.5 rounded-lg bg-[#F0FDF4] border border-[#BBF7D0] p-3.5 text-xs text-[#166534]">
                <CheckCircle2 className="w-4 h-4 text-[#16A34A] shrink-0 mt-0.5" />
                <span>{notice}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              {(mode === 'bootstrap' || mode === 'invite') && (
                <div>
                  <label className="block text-xs font-semibold text-[#172033] mb-1.5">
                    Full Name {mode === 'invite' ? '(Optional)' : ''}
                  </label>
                  <input
                    type="text"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    required={mode === 'bootstrap'}
                    placeholder="Alex Rivera"
                    className="w-full rounded-lg bg-[#FFFFFF] border border-[#E2E8F0] px-3.5 py-2.5 text-sm text-[#172033] placeholder:text-[#94A3B8] focus:border-[#2563EB]"
                  />
                </div>
              )}

              {(mode === 'login' || mode === 'bootstrap' || mode === 'forgot') && (
                <div>
                  <label className="block text-xs font-semibold text-[#172033] mb-1.5">
                    Work Email
                  </label>
                  <div className="relative">
                    <Mail className="w-4 h-4 text-[#94A3B8] absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      type="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      required
                      placeholder="admin@sentinellab.demo"
                      className="w-full rounded-lg bg-[#FFFFFF] border border-[#E2E8F0] pl-10 pr-3.5 py-2.5 text-sm text-[#172033] placeholder:text-[#94A3B8] focus:border-[#2563EB]"
                    />
                  </div>
                </div>
              )}

              {(mode === 'reset' || mode === 'invite') && (
                <div>
                  <label className="block text-xs font-semibold text-[#172033] mb-1.5">
                    {mode === 'invite' ? 'Invitation Token' : 'One-Time Reset Token'}
                  </label>
                  <div className="relative">
                    <KeyRound className="w-4 h-4 text-[#94A3B8] absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      value={token}
                      onChange={(e) => setToken(e.target.value)}
                      required
                      placeholder="Paste secure token issued by Administrator"
                      className="w-full rounded-lg bg-[#FFFFFF] border border-[#E2E8F0] pl-10 pr-3.5 py-2.5 text-sm font-mono text-[#172033] placeholder:text-[#94A3B8] focus:border-[#2563EB]"
                    />
                  </div>
                </div>
              )}

              {mode !== 'forgot' && (
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <label className="text-xs font-semibold text-[#172033]">
                      {mode === 'reset' ? 'New Password' : 'Password'}
                    </label>
                    {mode === 'login' && (
                      <button
                        type="button"
                        onClick={() => {
                          clearFeedback();
                          setMode('forgot');
                        }}
                        className="text-xs font-medium text-[#2563EB] hover:text-[#1D4ED8] hover:underline cursor-pointer"
                      >
                        Forgot password?
                      </button>
                    )}
                  </div>
                  <div className="relative">
                    <Lock className="w-4 h-4 text-[#94A3B8] absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      type={showPassword ? 'text' : 'password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      required
                      placeholder={
                        mode === 'login'
                          ? 'Enter password'
                          : 'Min 8 chars, upper, lower & digit'
                      }
                      className="w-full rounded-lg bg-[#FFFFFF] border border-[#E2E8F0] pl-10 pr-10 py-2.5 text-sm text-[#172033] placeholder:text-[#94A3B8] focus:border-[#2563EB]"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-[#64748B] hover:text-[#172033] cursor-pointer"
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>
              )}

              {(mode === 'login' || mode === 'bootstrap' || mode === 'invite') && (
                <label className="flex items-center gap-2.5 text-xs text-[#64748B] cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={rememberMe}
                    onChange={(e) => setRememberMe(e.target.checked)}
                    className="rounded border-[#E2E8F0] bg-[#FFFFFF] accent-[#2563EB]"
                  />
                  Keep me signed in on this browser (7-day HttpOnly session)
                </label>
              )}

              <button
                type="submit"
                disabled={loading}
                className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-[#2563EB] hover:bg-[#1D4ED8] text-[#FFFFFF] font-semibold text-sm py-2.5 transition-colors disabled:opacity-50 cursor-pointer"
              >
                {loading
                  ? 'Authenticating...'
                  : mode === 'bootstrap'
                  ? 'Initialize Workspace'
                  : mode === 'forgot'
                  ? 'Submit Reset Request'
                  : mode === 'reset'
                  ? 'Update Password'
                  : mode === 'invite'
                  ? 'Accept Invite & Sign In'
                  : 'Sign In'}
                {!loading && <ArrowRight className="w-4 h-4" />}
              </button>
            </form>

            {/* Secondary Mode Switchers */}
            <div className="mt-5 pt-4 border-t border-[#E5E7EB] flex flex-wrap items-center justify-between gap-3 text-xs text-[#64748B]">
              {mode !== 'login' && !needsBootstrap && (
                <button
                  type="button"
                  onClick={() => {
                    clearFeedback();
                    setMode('login');
                  }}
                  className="font-medium text-[#2563EB] hover:text-[#1D4ED8] hover:underline cursor-pointer"
                >
                  Back to Sign In
                </button>
              )}
              {mode === 'login' && (
                <>
                  <button
                    type="button"
                    onClick={() => {
                      clearFeedback();
                      setMode('invite');
                    }}
                    className="inline-flex items-center gap-1.5 text-[#64748B] hover:text-[#172033] cursor-pointer"
                  >
                    <UserPlus className="w-3.5 h-3.5 text-[#2563EB]" />
                    Have an invite token?
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      clearFeedback();
                      setMode('reset');
                    }}
                    className="text-[#64748B] hover:text-[#172033] cursor-pointer"
                  >
                    Apply reset token
                  </button>
                </>
              )}
              {mode === 'forgot' && (
                <button
                  type="button"
                  onClick={() => {
                    clearFeedback();
                    setMode('reset');
                  }}
                  className="font-medium text-[#2563EB] hover:text-[#1D4ED8] hover:underline cursor-pointer"
                >
                  Already have a reset token?
                </button>
              )}
            </div>
          </div>

          {/* Ready-to-Use Sandbox Demo Credentials */}
          {mode === 'login' && (
            <div className="rounded-2xl bg-[#FFFFFF] border border-[#D6E4FF] shadow-xs p-5 space-y-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-[#172033]">
                  <ShieldCheck className="w-4 h-4 text-[#2563EB]" />
                  Demo Sandbox Accounts
                </div>
                <span className="text-[11px] text-[#64748B]">Click a role to auto-fill</span>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5 p-1 rounded-lg bg-[#EFF6FF] border border-[#DBEAFE]">
                {DEMO_ACCOUNTS.map((preset) => {
                  const selected = preset.email === activePreset.email;
                  return (
                    <button
                      key={preset.email}
                      type="button"
                      onClick={() => applyDemoAccount(preset)}
                      className={`px-2.5 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                        selected
                          ? 'bg-[#FFFFFF] text-[#1E40AF] font-semibold shadow-xs border border-[#BFDBFE]'
                          : 'text-[#64748B] hover:text-[#172033] border border-transparent'
                      }`}
                    >
                      {preset.shortRole}
                    </button>
                  );
                })}
              </div>

              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1">
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2 text-xs">
                    <span className="text-[#64748B] w-14 shrink-0">Email:</span>
                    <code className="font-mono text-[#172033] truncate">{activePreset.email}</code>
                    <button
                      type="button"
                      onClick={() => handleCopy('email', activePreset.email)}
                      className="text-[#94A3B8] hover:text-[#2563EB] cursor-pointer"
                      aria-label="Copy demo email"
                    >
                      {copiedField === 'email' ? (
                        <Check className="w-3.5 h-3.5 text-[#16A34A]" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>
                  <div className="flex items-center gap-2 text-xs">
                    <span className="text-[#64748B] w-14 shrink-0">Pass:</span>
                    <code className="font-mono text-[#172033] truncate">
                      {activePreset.password}
                    </code>
                    <button
                      type="button"
                      onClick={() => handleCopy('password', activePreset.password)}
                      className="text-[#94A3B8] hover:text-[#2563EB] cursor-pointer"
                      aria-label="Copy demo password"
                    >
                      {copiedField === 'password' ? (
                        <Check className="w-3.5 h-3.5 text-[#16A34A]" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>
                  <div className="text-[11px] text-[#64748B]">{activePreset.scopeNote}</div>
                </div>

                <button
                  type="button"
                  disabled={loading}
                  onClick={() => handleInstantDemoSignIn(activePreset)}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold text-[#1E40AF] bg-[#EFF6FF] hover:bg-[#DBEAFE] border border-[#BFDBFE] transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  Enter as {activePreset.shortRole}
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
