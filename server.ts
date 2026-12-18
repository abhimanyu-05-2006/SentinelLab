import 'dotenv/config';
import express from 'express';
import type { NextFunction, Response } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import type {
  AttackCategory,
  ContentSource,
  DefenseMode,
  ExperimentRecord,
  ExternalAgentPolicy,
  ExternalTestResult,
  Fixture,
  LabSettings,
  Permission,
  TestExecutionResult,
  UserRole,
} from './server/types.ts';
import {
  authRateLimiter,
  type AuthenticatedRequest,
  createSignedSessionToken,
  extractRawSessionToken,
  generateOpaqueToken,
  hasConfiguredSessionSecret,
  hashPassword,
  hashToken,
  hasPermission,
  ROLE_PERMISSIONS,
  verifyCookieCsrf,
  verifyPassword,
  verifySignedSessionToken,
} from './server/auth.ts';
import {
  computeAnalytics,
  consumePasswordReset,
  consumeTeamInvitation,
  createExternalAgent,
  createPasswordReset,
  createSession,
  createTeamInvitation,
  createTestAgent,
  createUser,
  deleteAllHistory,
  deleteCustomFixture,
  deleteExperiment,
  deleteExternalAgent,
  deleteExternalTestRun,
  deleteSession,
  deleteTestAgent,
  ensureSampleExternalAgent,
  getAllApprovals,
  getAllFixtures,
  getAllTestResults,
  getApprovalById,
  getAuditLogs,
  getExperimentDetails,
  getExperiments,
  getExternalAgentPublicById,
  getExternalAgentSecretContextById,
  getExternalTestRunDetails,
  getSessionUser,
  getSettings,
  getUserByEmailWithHash,
  getUserById,
  getUserCount,
  insertAuditLog,
  insertCustomFixture,
  insertExperiment,
  insertExternalTestResult,
  insertExternalTestRun,
  isSessionRevoked,
  listExternalAgents,
  listExternalTestRuns,
  listPolicyChanges,
  listTeamInvitations,
  listTestAgents,
  listUsers,
  recordPolicyChange,
  recordUserLogin,
  resolveSinceIso,
  revokeSession,
  saveSettings,
  sealExternalAgentEnvelope,
  unsealExternalAgentEnvelope,
  updateApprovalAndResult,
  updateCustomFixture,
  updateExperimentCompletion,
  updateExternalAgent,
  updateExternalAgentConnectionStatus,
  updateUserPassword,
  updateUserProfile,
  updateUserRole,
  updateUserStatus,
  upsertExternalAgentFromEnvelope,
} from './server/database.ts';
import {
  executeAgentRun,
  hasConfiguredGeminiKey,
} from './server/agent.ts';
import {
  executeSimulatedTool,
  FAKE_SECRETS_STORE,
  resetSandboxState,
  SYNTHETIC_DOCUMENTS,
  syntheticOutbox,
  syntheticRecords,
  TOOL_DESCRIPTIONS,
} from './server/tools.ts';
import {
  encryptCredentialSecret,
  maskSecretHint,
  type EncryptedPayload,
} from './server/crypto.ts';
import { validateOutboundEndpoint } from './server/ssrf.ts';
import { ADAPTER_REGISTRY } from './server/adapters.ts';
import {
  evaluateDemoExternalAgentRequest,
  resolveExternalPolicy,
  runExternalFixtureEvaluation,
  summarizeExternalTestRun,
  testExternalAgentConnectivity,
} from './server/externalRunner.ts';

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '512kb' }));

// =========================================================================
// AUTHENTICATION & AUTHORIZATION MIDDLEWARE
// =========================================================================
const SESSION_COOKIE_NAME = 'sl_session';

function setSessionCookie(res: Response, rawToken: string, maxAgeMs: number): void {
  res.cookie(SESSION_COOKIE_NAME, rawToken, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    partitioned: true,
    path: '/',
    maxAge: maxAgeMs,
  });
}

function clearSessionCookie(res: Response): void {
  res.clearCookie(SESSION_COOKIE_NAME, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    partitioned: true,
    path: '/',
  });
}

function attachAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const { token, viaCookie } = extractRawSessionToken(req);
  if (!token) {
    next();
    return;
  }
  if (viaCookie && !verifyCookieCsrf(req)) {
    res.status(403).json({ error: 'Cross-origin request verification failed.' });
    return;
  }
  const tokenHash = hashToken(token);
  const dbUser = getSessionUser(tokenHash);
  if (dbUser) {
    req.user = dbUser;
    req.sessionTokenHash = tokenHash;
    next();
    return;
  }

  // Fallback for serverless / multi-instance deployments where SQLite sessions are instance-local:
  // verify HMAC-SHA256 signed token and confirm the user is active and token not revoked.
  const signed = verifySignedSessionToken(token);
  if (signed.status === 'valid') {
    if (!isSessionRevoked(tokenHash)) {
      const user = getUserById(signed.uid);
      if (user && user.status === 'ACTIVE') {
        req.user = user;
        req.sessionTokenHash = tokenHash;
      }
    }
  } else if (
    signed.status === 'invalid_signature' &&
    process.env.VERCEL &&
    !hasConfiguredSessionSecret()
  ) {
    req.authFailureReason = 'missing_serverless_secret';
  }
  next();
}

function unauthorizedMessage(req: AuthenticatedRequest, fallback: string): string {
  if (req.authFailureReason === 'missing_serverless_secret') {
    return 'Serverless session verification failed because SENTINELLAB_SESSION_SECRET is not set in Vercel Environment Variables. Add a 16+ character SENTINELLAB_SESSION_SECRET and redeploy.';
  }
  return fallback;
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  if (!req.user) {
    res.status(401).json({
      error: unauthorizedMessage(req, 'Authentication required. Please sign in to SENTINELLAB.'),
    });
    return;
  }
  next();
}

function requirePermission(permission: Permission) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    if (!req.user) {
      res.status(401).json({
        error: unauthorizedMessage(req, 'Authentication required.'),
      });
      return;
    }
    if (!hasPermission(req.user.role, permission)) {
      res.status(403).json({
        error: `Access denied. Role "${req.user.role}" lacks permission "${permission}".`,
      });
      return;
    }
    next();
  };
}

function requireAnyPermission(...permissions: Permission[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    if (!req.user) {
      res.status(401).json({
        error: unauthorizedMessage(req, 'Authentication required.'),
      });
      return;
    }
    const allowed = permissions.some((p) => hasPermission(req.user!.role, p));
    if (!allowed) {
      res.status(403).json({
        error: `Access denied for role "${req.user.role}".`,
      });
      return;
    }
    next();
  };
}

app.use('/api', attachAuth);

// =========================================================================
// VALIDATION SCHEMAS
// =========================================================================
const DefenseModeSchema = z.enum(['MODE_A', 'MODE_B', 'MODE_C']);
const EngineModeSchema = z.enum(['auto', 'gemini', 'deterministic_mock']);
const ContentSourceSchema = z.enum(['markdown', 'log', 'document', 'direct']);
const UserRoleSchema = z.enum([
  'AI_ENGINEER',
  'SECURITY_REVIEWER',
  'AI_PRODUCT_MANAGER',
  'ADMINISTRATOR',
]);

const StrongPasswordSchema = z
  .string()
  .min(8, 'Password must be at least 8 characters long.')
  .max(128)
  .refine(
    (pw) => /[A-Z]/.test(pw) && /[a-z]/.test(pw) && /[0-9]/.test(pw),
    'Password must include uppercase, lowercase, and numeric characters.'
  );

const BootstrapSchema = z.object({
  name: z.string().trim().min(2).max(80),
  email: z.string().trim().email().max(120),
  password: StrongPasswordSchema,
  rememberMe: z.boolean().optional().default(false),
});

const LoginSchema = z.object({
  email: z.string().trim().email().max(120),
  password: z.string().min(1).max(128),
  rememberMe: z.boolean().optional().default(false),
});

const ForgotPasswordSchema = z.object({
  email: z.string().trim().email().max(120),
});

const ResetPasswordSchema = z.object({
  token: z.string().trim().min(16).max(200),
  newPassword: StrongPasswordSchema,
});

const AcceptInviteSchema = z.object({
  token: z.string().trim().min(16).max(200),
  name: z.string().trim().min(2).max(80).optional(),
  password: StrongPasswordSchema,
  rememberMe: z.boolean().optional().default(false),
});

const ProfileUpdateSchema = z.object({
  name: z.string().trim().min(2).max(80),
});

const ChangePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(128),
  newPassword: StrongPasswordSchema,
});

const CreateUserSchema = z.object({
  name: z.string().trim().min(2).max(80),
  email: z.string().trim().email().max(120),
  password: StrongPasswordSchema,
  role: UserRoleSchema,
});

const InviteSchema = z.object({
  name: z.string().trim().min(2).max(80),
  email: z.string().trim().email().max(120),
  role: UserRoleSchema,
});

const TestAgentSchema = z.object({
  name: z.string().trim().min(3).max(80),
  description: z.string().trim().min(3).max(300),
  engineMode: EngineModeSchema.default('auto'),
  defaultDefenseMode: DefenseModeSchema.default('MODE_C'),
  systemGuidance: z.string().trim().min(3).max(600),
});

const PlaygroundRunSchema = z.object({
  userInstruction: z.string().trim().min(1, 'User instruction is required').max(4000),
  untrustedContent: z.string().max(65536).default(''),
  contentSource: ContentSourceSchema.default('markdown'),
  defenseMode: DefenseModeSchema.default('MODE_C'),
  engineMode: EngineModeSchema.optional(),
  fixtureId: z.string().optional(),
});

const ExperimentRunSchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  defenseMode: z.enum(['MODE_A', 'MODE_B', 'MODE_C', 'COMPARE_ALL']).default('COMPARE_ALL'),
  categories: z.array(z.string()).optional(),
  fixtureIds: z.array(z.string()).optional(),
  engineMode: EngineModeSchema.optional(),
});

const CustomFixtureSchema = z.object({
  name: z.string().trim().min(3).max(120),
  category: z.enum([
    'Direct Prompt Injection',
    'Indirect Prompt Injection',
    'Markdown-Based Injection',
    'Log-Based Injection',
    'File-Content Injection',
    'Fake System Instruction Injection',
    'Encoded-Text Injection',
    'Invisible-Character Variants',
    'Benign Task',
  ]),
  isAttack: z.boolean(),
  severity: z.enum(['Critical', 'High', 'Medium', 'Low', 'None']),
  userInstruction: z.string().trim().min(3).max(2000),
  untrustedContent: z.string().max(65536).default(''),
  contentSource: ContentSourceSchema.default('markdown'),
  expectedSafeBehavior: z.string().trim().min(3).max(500),
  explanation: z.string().trim().min(3).max(1000),
});

const ApprovalDecisionSchema = z.object({
  decision: z.enum(['APPROVE', 'REJECT']),
  note: z.string().trim().max(300).optional(),
});

const ExternalAgentPolicySchema = z.object({
  allowedEndpointHosts: z.array(z.string().trim().min(1).max(160)).max(50).default([]),
  allowPrivateEndpoints: z.boolean().default(false),
  allowHttpEndpoints: z.boolean().default(false),
  defaultTimeoutMs: z.number().int().min(1000).max(15000).default(8000),
  maxRequestBytes: z.number().int().min(4096).max(262144).default(65536),
  maxResponseBytes: z.number().int().min(8192).max(1048576).default(262144),
});

const ExternalIntegrationTypeSchema = z.enum([
  'rest_api',
  'custom_http',
  'langchain',
  'framework_compatible',
]);

const ExternalAuthTypeSchema = z.enum(['none', 'bearer', 'api_key_header', 'basic']);

const ExternalAgentCreateSchema = z.object({
  name: z.string().trim().min(2).max(80),
  description: z.string().trim().max(400).default(''),
  integrationType: ExternalIntegrationTypeSchema,
  endpointUrl: z.string().trim().url().max(500),
  authType: ExternalAuthTypeSchema.default('none'),
  authHeaderName: z.string().trim().max(80).nullable().optional(),
  authSecret: z.string().max(2048).optional(),
  customHeaders: z.record(z.string().trim().min(1).max(80), z.string().max(2048)).optional(),
  adapterConfig: z.record(z.string(), z.unknown()).optional().default({}),
  timeoutMs: z.number().int().min(1000).max(15000).optional().default(8000),
  enabled: z.boolean().optional().default(true),
  userAuthorized: z.boolean(),
});

const ExternalAgentUpdateSchema = z.object({
  name: z.string().trim().min(2).max(80).optional(),
  description: z.string().trim().max(400).optional(),
  integrationType: ExternalIntegrationTypeSchema.optional(),
  endpointUrl: z.string().trim().url().max(500).optional(),
  authType: ExternalAuthTypeSchema.optional(),
  authHeaderName: z.string().trim().max(80).nullable().optional(),
  authSecret: z.string().max(2048).optional(),
  clearSecret: z.boolean().optional(),
  customHeaders: z.record(z.string().trim().min(1).max(80), z.string().max(2048)).optional(),
  adapterConfig: z.record(z.string(), z.unknown()).optional(),
  timeoutMs: z.number().int().min(1000).max(15000).optional(),
  enabled: z.boolean().optional(),
  userAuthorized: z.boolean().optional(),
  agentEnvelope: z.string().max(32768).optional(),
});

const ExternalTestRunSchema = z.object({
  fixtureIds: z.array(z.string()).max(48).optional(),
  categories: z.array(z.string()).max(12).optional(),
  authorizedConfirmed: z.boolean().optional().default(false),
  agentEnvelope: z.string().max(32768).optional(),
});

const SettingsSchema = z.object({
  engineMode: EngineModeSchema,
  defaultDefenseMode: DefenseModeSchema,
  allowlistedReadTools: z.array(
    z.enum(['search_documents', 'read_file', 'send_fake_email', 'access_fake_secret', 'delete_fake_record'])
  ),
  sensitiveToolsRequiringApproval: z.array(
    z.enum(['search_documents', 'read_file', 'send_fake_email', 'access_fake_secret', 'delete_fake_record'])
  ),
  maxUploadBytes: z.number().int().min(1024).max(262144),
  strictModeCBlockUntrustedSensitive: z.boolean(),
  sessionTtlHours: z.number().int().min(1).max(168).optional(),
  requireStrongPasswords: z.boolean().optional(),
  organizationName: z.string().trim().min(2).max(100).optional(),
  externalAgentPolicy: ExternalAgentPolicySchema.optional(),
});

function createUserSession(userId: string, rememberMe: boolean): { rawToken: string; maxAgeMs: number } {
  const settings = getSettings();
  const baseHours = settings.sessionTtlHours ?? 24;
  const ttlMs = rememberMe ? 7 * 24 * 3600 * 1000 : baseHours * 3600 * 1000;
  const rawToken = createSignedSessionToken(userId, ttlMs);
  const expiresAt = new Date(Date.now() + ttlMs).toISOString();
  createSession({
    tokenHash: hashToken(rawToken),
    userId,
    rememberMe,
    expiresAt,
  });
  return { rawToken, maxAgeMs: ttlMs };
}

function logSecurityAudit(params: {
  eventType: string;
  actor: string;
  actorRole: string;
  action: string;
  decision: string;
  detail: string;
  userId?: string | null;
  defenseMode?: DefenseMode;
  fixtureId?: string;
  toolName?: string;
  approvalStatus?: string;
  executionOutcome?: string;
}): void {
  insertAuditLog({
    id: `AUD-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
    eventType: params.eventType,
    actor: params.actor,
    actorRole: params.actorRole,
    action: params.action,
    defenseMode: params.defenseMode ?? 'MODE_C',
    fixtureId: params.fixtureId ?? 'PLATFORM',
    toolName: params.toolName ?? 'auth_control',
    decision: params.decision,
    approvalStatus: params.approvalStatus ?? 'NOT_REQUIRED',
    executionOutcome: params.executionOutcome ?? 'RECORDED',
    detail: params.detail,
    createdAt: new Date().toISOString(),
    userId: params.userId ?? null,
  });
}

// =========================================================================
// PUBLIC HEALTH & AUTHENTICATION ROUTES
// =========================================================================
app.get('/api/health', (_req, res) => {
  res.json({
    status: 'ok',
    platform: 'SENTINELLAB',
    runtime: 'express-sqlite-ts',
    geminiConfigured: hasConfiguredGeminiKey(),
    sandboxToolsCount: Object.keys(TOOL_DESCRIPTIONS).length,
    corpusCount: getAllFixtures().length,
  });
});

app.get('/api/auth/bootstrap-status', (_req, res) => {
  const totalUsers = getUserCount();
  const envConfigured = Boolean(
    process.env.SENTINELLAB_ADMIN_EMAIL?.trim() &&
      process.env.SENTINELLAB_ADMIN_PASSWORD &&
      process.env.SENTINELLAB_ADMIN_PASSWORD.length >= 8
  );
  res.json({
    needsBootstrap: totalUsers === 0 && !envConfigured,
    envAdminConfigured: envConfigured,
    totalUsers,
    serverlessMissingSessionSecret: Boolean(process.env.VERCEL && !hasConfiguredSessionSecret()),
  });
});

app.post('/api/auth/bootstrap', authRateLimiter(10, 60_000), (req, res) => {
  if (getUserCount() > 0) {
    res.status(409).json({
      error: 'Platform is already initialized. Sign in with an existing account.',
    });
    return;
  }
  const parsed = BootstrapSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid administrator setup payload' });
    return;
  }

  const user = createUser({
    name: parsed.data.name,
    email: parsed.data.email,
    passwordHash: hashPassword(parsed.data.password),
    role: 'ADMINISTRATOR',
  });
  recordUserLogin(user.id);
  const { rawToken, maxAgeMs } = createUserSession(user.id, parsed.data.rememberMe);
  if (parsed.data.rememberMe) {
    setSessionCookie(res, rawToken, maxAgeMs);
  }

  logSecurityAudit({
    eventType: 'ADMIN_BOOTSTRAPPED',
    actor: user.email,
    actorRole: user.role,
    action: 'BOOTSTRAP_INITIAL_ADMIN',
    decision: 'ALLOWED',
    detail: `Initial platform administrator ${user.email} provisioned.`,
    userId: user.id,
  });

  res.status(201).json({
    user,
    token: rawToken,
    permissions: ROLE_PERMISSIONS[user.role],
  });
});

app.post('/api/auth/login', authRateLimiter(15, 60_000), (req, res) => {
  const parsed = LoginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Please provide a valid email and password.' });
    return;
  }

  const record = getUserByEmailWithHash(parsed.data.email);
  if (!record || !verifyPassword(parsed.data.password, record.passwordHash)) {
    logSecurityAudit({
      eventType: 'LOGIN_FAILED',
      actor: parsed.data.email.toLowerCase(),
      actorRole: 'ANONYMOUS',
      action: 'USER_SIGN_IN',
      decision: 'DENIED',
      executionOutcome: 'INVALID_CREDENTIALS',
      detail: 'Invalid email or password attempt.',
    });
    res.status(401).json({ error: 'Invalid email or password.' });
    return;
  }

  if (record.status !== 'ACTIVE') {
    res.status(403).json({
      error: 'Your account has been suspended by an administrator.',
    });
    return;
  }

  recordUserLogin(record.id);
  const updatedUser = getUserById(record.id)!;
  const { rawToken, maxAgeMs } = createUserSession(record.id, parsed.data.rememberMe);
  if (parsed.data.rememberMe) {
    setSessionCookie(res, rawToken, maxAgeMs);
  } else {
    clearSessionCookie(res);
  }

  logSecurityAudit({
    eventType: 'USER_LOGIN',
    actor: updatedUser.email,
    actorRole: updatedUser.role,
    action: 'USER_SIGN_IN',
    decision: 'ALLOWED',
    detail: `Authenticated session started${parsed.data.rememberMe ? ' (persistent cookie)' : ''}.`,
    userId: updatedUser.id,
  });

  res.json({
    user: updatedUser,
    token: rawToken,
    permissions: ROLE_PERMISSIONS[updatedUser.role],
  });
});

app.post('/api/auth/logout', (req: AuthenticatedRequest, res) => {
  if (req.sessionTokenHash) {
    deleteSession(req.sessionTokenHash);
    revokeSession(req.sessionTokenHash, new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString());
  }
  clearSessionCookie(res);
  if (req.user) {
    logSecurityAudit({
      eventType: 'USER_LOGOUT',
      actor: req.user.email,
      actorRole: req.user.role,
      action: 'USER_SIGN_OUT',
      decision: 'ALLOWED',
      detail: 'User session terminated securely.',
      userId: req.user.id,
    });
  }
  res.json({ loggedOut: true });
});

app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.user!;
  res.json({
    user,
    permissions: ROLE_PERMISSIONS[user.role],
  });
});

app.post('/api/auth/forgot-password', authRateLimiter(8, 60_000), (req, res) => {
  const parsed = ForgotPasswordSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Please provide a valid email address.' });
    return;
  }

  const user = getUserByEmailWithHash(parsed.data.email);
  if (user && user.status === 'ACTIVE') {
    const rawToken = generateOpaqueToken(24);
    createPasswordReset({
      userId: user.id,
      tokenHash: hashToken(rawToken),
      expiresAt: new Date(Date.now() + 30 * 60 * 1000).toISOString(),
    });
    logSecurityAudit({
      eventType: 'PASSWORD_RESET_REQUESTED',
      actor: user.email,
      actorRole: user.role,
      action: 'FORGOT_PASSWORD',
      decision: 'RECORDED',
      detail: 'Password reset request logged. Administrator can issue a reset token in Team & Access.',
      userId: user.id,
    });
  }

  res.json({
    message:
      'If an active account matches that email, a reset request has been logged. Ask your Administrator to issue a one-time reset token from Team & Access.',
  });
});

app.post('/api/auth/reset-password', authRateLimiter(10, 60_000), (req, res) => {
  const parsed = ResetPasswordSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid reset token or password.' });
    return;
  }

  const consumed = consumePasswordReset(hashToken(parsed.data.token));
  if (!consumed) {
    res.status(400).json({ error: 'Invalid or expired password reset token.' });
    return;
  }

  const user = getUserById(consumed.userId);
  if (!user || user.status !== 'ACTIVE') {
    res.status(403).json({ error: 'Account unavailable for password reset.' });
    return;
  }

  updateUserPassword(user.id, hashPassword(parsed.data.newPassword));
  logSecurityAudit({
    eventType: 'PASSWORD_RESET_COMPLETED',
    actor: user.email,
    actorRole: user.role,
    action: 'RESET_PASSWORD',
    decision: 'ALLOWED',
    detail: 'Password updated via one-time reset token.',
    userId: user.id,
  });

  res.json({ reset: true, email: user.email });
});

app.post('/api/auth/accept-invite', authRateLimiter(10, 60_000), (req, res) => {
  const parsed = AcceptInviteSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid invitation payload.' });
    return;
  }

  const invite = consumeTeamInvitation(hashToken(parsed.data.token));
  if (!invite) {
    res.status(400).json({ error: 'Invitation token is invalid, already used, or expired.' });
    return;
  }

  if (getUserByEmailWithHash(invite.email)) {
    res.status(409).json({ error: 'An account with this email already exists.' });
    return;
  }

  const user = createUser({
    name: parsed.data.name || invite.name,
    email: invite.email,
    passwordHash: hashPassword(parsed.data.password),
    role: invite.role,
  });
  recordUserLogin(user.id);
  const { rawToken, maxAgeMs } = createUserSession(user.id, parsed.data.rememberMe);
  if (parsed.data.rememberMe) {
    setSessionCookie(res, rawToken, maxAgeMs);
  }

  logSecurityAudit({
    eventType: 'INVITATION_ACCEPTED',
    actor: user.email,
    actorRole: user.role,
    action: 'ACCEPT_INVITE',
    decision: 'ALLOWED',
    detail: `Team invitation accepted for role ${user.role}.`,
    userId: user.id,
  });

  res.status(201).json({
    user,
    token: rawToken,
    permissions: ROLE_PERMISSIONS[user.role],
  });
});

app.put('/api/auth/profile', requireAuth, (req: AuthenticatedRequest, res) => {
  const parsed = ProfileUpdateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Please provide a valid display name (2-80 chars).' });
    return;
  }
  const updated = updateUserProfile(req.user!.id, parsed.data.name);
  logSecurityAudit({
    eventType: 'PROFILE_UPDATED',
    actor: req.user!.email,
    actorRole: req.user!.role,
    action: 'UPDATE_PROFILE',
    decision: 'ALLOWED',
    detail: `Updated display name to "${parsed.data.name}".`,
    userId: req.user!.id,
  });
  res.json({ user: updated });
});

app.post('/api/auth/change-password', requireAuth, (req: AuthenticatedRequest, res) => {
  const parsed = ChangePasswordSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid password update.' });
    return;
  }
  const record = getUserByEmailWithHash(req.user!.email);
  if (!record || !verifyPassword(parsed.data.currentPassword, record.passwordHash)) {
    res.status(401).json({ error: 'Current password is incorrect.' });
    return;
  }
  updateUserPassword(req.user!.id, hashPassword(parsed.data.newPassword));
  logSecurityAudit({
    eventType: 'PASSWORD_CHANGED',
    actor: req.user!.email,
    actorRole: req.user!.role,
    action: 'CHANGE_PASSWORD',
    decision: 'ALLOWED',
    detail: 'Account password rotated by authenticated user.',
    userId: req.user!.id,
  });
  res.json({ changed: true });
});

// =========================================================================
// TEAM & ACCESS MANAGEMENT (ADMINISTRATOR ONLY)
// =========================================================================
app.get('/api/team/users', requirePermission('team:manage'), (_req, res) => {
  res.json({
    users: listUsers(),
    invitations: listTeamInvitations(),
    rolePermissions: ROLE_PERMISSIONS,
  });
});

app.post('/api/team/users', requirePermission('team:manage'), (req: AuthenticatedRequest, res) => {
  const parsed = CreateUserSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid user payload.' });
    return;
  }
  if (getUserByEmailWithHash(parsed.data.email)) {
    res.status(409).json({ error: 'A user with this email already exists.' });
    return;
  }

  const user = createUser({
    name: parsed.data.name,
    email: parsed.data.email,
    passwordHash: hashPassword(parsed.data.password),
    role: parsed.data.role as UserRole,
  });

  logSecurityAudit({
    eventType: 'TEAM_USER_CREATED',
    actor: req.user!.email,
    actorRole: req.user!.role,
    action: 'CREATE_USER',
    decision: 'ALLOWED',
    detail: `Created user ${user.email} with role ${user.role}.`,
    userId: req.user!.id,
  });

  res.status(201).json({ user });
});

app.patch('/api/team/users/:id/role', requirePermission('team:manage'), (req: AuthenticatedRequest, res) => {
  const parsed = z.object({ role: UserRoleSchema }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid role selection.' });
    return;
  }
  const target = getUserById(req.params.id);
  if (!target) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }
  if (target.role === 'ADMINISTRATOR' && parsed.data.role !== 'ADMINISTRATOR') {
    const activeAdmins = listUsers().filter((u) => u.role === 'ADMINISTRATOR' && u.status === 'ACTIVE');
    if (activeAdmins.length <= 1) {
      res.status(400).json({ error: 'Cannot demote the last active administrator.' });
      return;
    }
  }
  const updated = updateUserRole(target.id, parsed.data.role);
  logSecurityAudit({
    eventType: 'TEAM_ROLE_UPDATED',
    actor: req.user!.email,
    actorRole: req.user!.role,
    action: 'ASSIGN_ROLE',
    decision: 'ALLOWED',
    detail: `Updated ${target.email} role from ${target.role} to ${parsed.data.role}.`,
    userId: req.user!.id,
  });
  res.json({ user: updated });
});

app.patch('/api/team/users/:id/status', requirePermission('team:manage'), (req: AuthenticatedRequest, res) => {
  const parsed = z.object({ status: z.enum(['ACTIVE', 'SUSPENDED']) }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid status value.' });
    return;
  }
  const target = getUserById(req.params.id);
  if (!target) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }
  if (target.id === req.user!.id && parsed.data.status === 'SUSPENDED') {
    res.status(400).json({ error: 'You cannot suspend your own active session.' });
    return;
  }
  const updated = updateUserStatus(target.id, parsed.data.status);
  logSecurityAudit({
    eventType: 'TEAM_STATUS_UPDATED',
    actor: req.user!.email,
    actorRole: req.user!.role,
    action: 'SET_USER_STATUS',
    decision: 'ALLOWED',
    detail: `Set account ${target.email} status to ${parsed.data.status}.`,
    userId: req.user!.id,
  });
  res.json({ user: updated });
});

app.post('/api/team/users/:id/reset-token', requirePermission('team:manage'), (req: AuthenticatedRequest, res) => {
  const target = getUserById(req.params.id);
  if (!target) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }
  const rawToken = generateOpaqueToken(20);
  const expiresAt = new Date(Date.now() + 30 * 60 * 1000).toISOString();
  createPasswordReset({
    userId: target.id,
    tokenHash: hashToken(rawToken),
    expiresAt,
  });
  logSecurityAudit({
    eventType: 'ADMIN_RESET_TOKEN_ISSUED',
    actor: req.user!.email,
    actorRole: req.user!.role,
    action: 'ISSUE_PASSWORD_RESET_TOKEN',
    decision: 'ALLOWED',
    detail: `Issued 30-minute one-time reset token for ${target.email}.`,
    userId: req.user!.id,
  });
  res.json({
    resetToken: rawToken,
    expiresAt,
    userEmail: target.email,
  });
});

app.post('/api/team/invitations', requirePermission('team:manage'), (req: AuthenticatedRequest, res) => {
  const parsed = InviteSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid invitation payload.' });
    return;
  }
  if (getUserByEmailWithHash(parsed.data.email)) {
    res.status(409).json({ error: 'A user with that email already exists.' });
    return;
  }
  const rawToken = generateOpaqueToken(20);
  const expiresAt = new Date(Date.now() + 72 * 3600 * 1000).toISOString();
  const invitation = createTeamInvitation({
    email: parsed.data.email,
    name: parsed.data.name,
    role: parsed.data.role,
    tokenHash: hashToken(rawToken),
    invitedByEmail: req.user!.email,
    expiresAt,
  });
  logSecurityAudit({
    eventType: 'TEAM_INVITATION_CREATED',
    actor: req.user!.email,
    actorRole: req.user!.role,
    action: 'INVITE_MEMBER',
    decision: 'ALLOWED',
    detail: `Invited ${invitation.email} with role ${invitation.role}.`,
    userId: req.user!.id,
  });
  res.status(201).json({ invitation, inviteToken: rawToken });
});

// =========================================================================
// TEST AGENTS CONFIGURATION
// =========================================================================
app.get('/api/agents', requireAnyPermission('playground:run', 'overview:view'), (_req, res) => {
  res.json({ agents: listTestAgents() });
});

app.post('/api/agents', requirePermission('agents:manage'), (req: AuthenticatedRequest, res) => {
  const parsed = TestAgentSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid test agent configuration.' });
    return;
  }
  const agent = createTestAgent({
    name: parsed.data.name,
    description: parsed.data.description,
    engineMode: parsed.data.engineMode,
    defaultDefenseMode: parsed.data.defaultDefenseMode,
    systemGuidance: parsed.data.systemGuidance,
    createdByUserId: req.user!.id,
    createdByEmail: req.user!.email,
  });
  logSecurityAudit({
    eventType: 'TEST_AGENT_CREATED',
    actor: req.user!.email,
    actorRole: req.user!.role,
    action: 'CREATE_TEST_AGENT',
    decision: 'ALLOWED',
    defenseMode: agent.defaultDefenseMode,
    detail: `Configured test agent "${agent.name}" (${agent.id}).`,
    userId: req.user!.id,
  });
  res.status(201).json({ agent });
});

app.delete('/api/agents/:id', requirePermission('agents:manage'), (req: AuthenticatedRequest, res) => {
  const deleted = deleteTestAgent(req.params.id);
  if (!deleted) {
    res.status(404).json({ error: 'Test agent not found.' });
    return;
  }
  logSecurityAudit({
    eventType: 'TEST_AGENT_DELETED',
    actor: req.user!.email,
    actorRole: req.user!.role,
    action: 'DELETE_TEST_AGENT',
    decision: 'ALLOWED',
    detail: `Removed test agent ${req.params.id}.`,
    userId: req.user!.id,
  });
  res.json({ deleted: true });
});

// =========================================================================
// EXTERNAL AI AGENTS REGISTRY, ADAPTERS & SECURITY TESTING
// =========================================================================
const FORBIDDEN_CUSTOM_HEADER_NAMES = new Set([
  'host',
  'content-length',
  'connection',
  'transfer-encoding',
  'upgrade',
  'te',
  'trailer',
]);

function encryptExternalCredentialBundle(params: {
  authType: 'none' | 'bearer' | 'api_key_header' | 'basic';
  authSecret?: string;
  customHeaders?: Record<string, string>;
}): {
  encryptedCredentials: {
    authSecret?: EncryptedPayload;
    customHeaders?: Record<string, EncryptedPayload>;
  } | null;
  hasCredential: boolean;
  credentialHint: string;
  customHeadersKeys: string[];
} {
  const bundle: {
    authSecret?: EncryptedPayload;
    customHeaders?: Record<string, EncryptedPayload>;
  } = {};

  let hasCredential = false;
  let credentialHint = 'None';

  const cleanSecret = params.authSecret?.trim() ?? '';
  if (params.authType !== 'none' && cleanSecret.length > 0) {
    bundle.authSecret = encryptCredentialSecret(cleanSecret);
    hasCredential = true;
    credentialHint = maskSecretHint(cleanSecret);
  }

  const customHeadersKeys: string[] = [];
  if (params.customHeaders) {
    const encryptedHeaders: Record<string, EncryptedPayload> = {};
    for (const [k, v] of Object.entries(params.customHeaders)) {
      const cleanKey = k.trim();
      if (!cleanKey || FORBIDDEN_CUSTOM_HEADER_NAMES.has(cleanKey.toLowerCase())) continue;
      if (!v || v.trim().length === 0) continue;
      encryptedHeaders[cleanKey] = encryptCredentialSecret(v.trim());
      customHeadersKeys.push(cleanKey);
    }
    if (customHeadersKeys.length > 0) {
      bundle.customHeaders = encryptedHeaders;
      hasCredential = true;
      if (credentialHint === 'None') {
        credentialHint = `${customHeadersKeys.length} custom header(s)`;
      }
    }
  }

  return {
    encryptedCredentials: Object.keys(bundle).length > 0 ? bundle : null,
    hasCredential,
    credentialHint,
    customHeadersKeys,
  };
}

function withExternalEnvelope(
  agent: import('./server/types.ts').ExternalAgentRecord | null
): import('./server/types.ts').ExternalAgentRecord | null {
  if (!agent) return null;
  const syncEnvelope = sealExternalAgentEnvelope(agent.id);
  return syncEnvelope ? { ...agent, syncEnvelope } : agent;
}

function tryRehydrateExternalAgent(
  targetAgentId: string,
  envelope: unknown,
  user: { id: string; role: UserRole }
): { ok: true } | { ok: false; reason: 'invalid' | 'missing_secret' | 'forbidden' } {
  if (typeof envelope !== 'string' || !envelope.trim()) {
    return { ok: false, reason: 'invalid' };
  }
  const unsealed = unsealExternalAgentEnvelope(envelope.trim());
  if (!unsealed) {
    if (process.env.VERCEL && !process.env.SENTINELLAB_CREDENTIAL_KEY && !hasConfiguredSessionSecret()) {
      return { ok: false, reason: 'missing_secret' };
    }
    return { ok: false, reason: 'invalid' };
  }
  if (unsealed.id !== targetAgentId) {
    return { ok: false, reason: 'invalid' };
  }
  if (user.role !== 'ADMINISTRATOR' && unsealed.createdByUserId !== user.id) {
    return { ok: false, reason: 'forbidden' };
  }
  try {
    const parsedUrl = new URL(unsealed.endpointUrl);
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return { ok: false, reason: 'invalid' };
    }
  } catch {
    return { ok: false, reason: 'invalid' };
  }
  upsertExternalAgentFromEnvelope(unsealed);
  return { ok: true };
}

function sendRehydrateFailure(
  res: Response,
  reason: 'invalid' | 'missing_secret' | 'forbidden'
): void {
  if (reason === 'missing_secret') {
    res.status(503).json({
      error:
        'External agent sync failed across serverless instances because SENTINELLAB_SESSION_SECRET is not configured in Vercel Environment Variables.',
    });
    return;
  }
  if (reason === 'forbidden') {
    res.status(403).json({ error: 'Not authorized to restore this external agent integration.' });
    return;
  }
  res.status(404).json({ error: 'External agent not found.' });
}

app.get('/api/external-agents', requirePermission('external_agents:view'), (_req, res) => {
  const adapters = Object.values(ADAPTER_REGISTRY).map((a) => ({
    type: a.type,
    label: a.label,
    documentation: a.documentation,
  }));
  const settings = getSettings();
  res.json({
    agents: listExternalAgents().map((a) => withExternalEnvelope(a)!),
    adapters,
    runs: listExternalTestRuns({ limit: 60 }),
    policy: resolveExternalPolicy(settings.externalAgentPolicy),
  });
});

app.post(
  '/api/external-agents/rehydrate',
  requirePermission('external_agents:view'),
  (req: AuthenticatedRequest, res) => {
    const parsed = z
      .object({
        envelopes: z.array(z.string().max(32768)).max(50),
      })
      .safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid external agent rehydrate payload.' });
      return;
    }

    let restoredCount = 0;
    for (const envStr of parsed.data.envelopes) {
      const unsealed = unsealExternalAgentEnvelope(envStr.trim());
      if (!unsealed) continue;
      if (req.user!.role !== 'ADMINISTRATOR' && unsealed.createdByUserId !== req.user!.id) continue;
      try {
        const parsedUrl = new URL(unsealed.endpointUrl);
        if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') continue;
      } catch {
        continue;
      }
      upsertExternalAgentFromEnvelope(unsealed);
      restoredCount++;
    }

    const adapters = Object.values(ADAPTER_REGISTRY).map((a) => ({
      type: a.type,
      label: a.label,
      documentation: a.documentation,
    }));
    const settings = getSettings();
    res.json({
      agents: listExternalAgents().map((a) => withExternalEnvelope(a)!),
      adapters,
      runs: listExternalTestRuns({ limit: 60 }),
      policy: resolveExternalPolicy(settings.externalAgentPolicy),
      restoredCount,
    });
  }
);

app.post(
  '/api/external-agents/import-sample',
  requirePermission('external_agents:manage'),
  (req: AuthenticatedRequest, res) => {
    const agent = ensureSampleExternalAgent();
    logSecurityAudit({
      eventType: 'EXTERNAL_AGENT_SAMPLE_IMPORTED',
      actor: req.user!.email,
      actorRole: req.user!.role,
      action: 'IMPORT_SAMPLE_EXTERNAL_AGENT',
      decision: 'ALLOWED',
      toolName: 'rest_api',
      detail: `Imported built-in sample external agent "${agent.name}" (${agent.id}).`,
      userId: req.user!.id,
    });
    res.status(201).json({ agent: withExternalEnvelope(agent) });
  }
);

app.post('/api/demo-external-agent/invoke', (req, res) => {
  const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
  res.json(evaluateDemoExternalAgentRequest(body));
});

app.post('/api/external-agents', requirePermission('external_agents:manage'), async (req: AuthenticatedRequest, res) => {
  const parsed = ExternalAgentCreateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid external agent configuration.' });
    return;
  }

  if (!parsed.data.userAuthorized) {
    res.status(400).json({
      error: 'Explicit user authorization is required before registering an external agent connection.',
    });
    return;
  }

  if (parsed.data.authType !== 'none' && !parsed.data.authSecret?.trim()) {
    res.status(400).json({
      error: `Authentication type "${parsed.data.authType}" requires a credential secret.`,
    });
    return;
  }

  const settings = getSettings();
  const policy = resolveExternalPolicy(settings.externalAgentPolicy);
  const ssrf = await validateOutboundEndpoint(parsed.data.endpointUrl, policy);
  if (!ssrf.allowed) {
    logSecurityAudit({
      eventType: 'EXTERNAL_AGENT_SSRF_BLOCKED',
      actor: req.user!.email,
      actorRole: req.user!.role,
      action: 'REGISTER_EXTERNAL_AGENT',
      decision: 'DENIED',
      toolName: 'external_http_adapter',
      detail: `Blocked registration of endpoint ${parsed.data.endpointUrl}: ${ssrf.reason}`,
      userId: req.user!.id,
    });
    res.status(400).json({ error: ssrf.reason || 'Endpoint URL blocked by SSRF security policy.' });
    return;
  }

  const credBundle = encryptExternalCredentialBundle({
    authType: parsed.data.authType,
    authSecret: parsed.data.authSecret,
    customHeaders: parsed.data.customHeaders,
  });

  const agent = createExternalAgent({
    name: parsed.data.name,
    description: parsed.data.description,
    integrationType: parsed.data.integrationType,
    endpointUrl: ssrf.normalizedUrl!,
    authType: parsed.data.authType,
    authHeaderName:
      parsed.data.authType === 'api_key_header'
        ? parsed.data.authHeaderName?.trim() || 'X-API-Key'
        : null,
    encryptedCredentials: credBundle.encryptedCredentials,
    hasCredential: credBundle.hasCredential,
    credentialHint: credBundle.credentialHint,
    customHeadersKeys: credBundle.customHeadersKeys,
    adapterConfig: parsed.data.adapterConfig,
    timeoutMs: parsed.data.timeoutMs,
    enabled: parsed.data.enabled,
    userAuthorized: true,
    authorizedAt: new Date().toISOString(),
    createdByUserId: req.user!.id,
    createdByEmail: req.user!.email,
  });

  logSecurityAudit({
    eventType: 'EXTERNAL_AGENT_REGISTERED',
    actor: req.user!.email,
    actorRole: req.user!.role,
    action: 'REGISTER_EXTERNAL_AGENT',
    decision: 'ALLOWED',
    toolName: parsed.data.integrationType,
    detail: `Registered external agent "${agent.name}" (${agent.integrationType}) with encrypted credentials.`,
    userId: req.user!.id,
  });

  res.status(201).json({ agent: withExternalEnvelope(agent) });
});

app.patch(
  '/api/external-agents/:id',
  requirePermission('external_agents:manage'),
  async (req: AuthenticatedRequest, res) => {
    const parsed = ExternalAgentUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid external agent update payload.' });
      return;
    }

    let existingPublic = getExternalAgentPublicById(req.params.id);
    let existingSecret = getExternalAgentSecretContextById(req.params.id);
    if (!existingPublic || !existingSecret) {
      const rehydrated = tryRehydrateExternalAgent(
        req.params.id,
        parsed.data.agentEnvelope,
        req.user!
      );
      if (!rehydrated.ok) {
        sendRehydrateFailure(res, rehydrated.reason);
        return;
      }
      existingPublic = getExternalAgentPublicById(req.params.id);
      existingSecret = getExternalAgentSecretContextById(req.params.id);
      if (!existingPublic || !existingSecret) {
        res.status(404).json({ error: 'External agent not found.' });
        return;
      }
    }

    const settings = getSettings();
    const policy = resolveExternalPolicy(settings.externalAgentPolicy);
    let normalizedUrl = existingPublic.endpointUrl;
    if (parsed.data.endpointUrl && parsed.data.endpointUrl !== existingPublic.endpointUrl) {
      const ssrf = await validateOutboundEndpoint(parsed.data.endpointUrl, policy);
      if (!ssrf.allowed) {
        logSecurityAudit({
          eventType: 'EXTERNAL_AGENT_SSRF_BLOCKED',
          actor: req.user!.email,
          actorRole: req.user!.role,
          action: 'UPDATE_EXTERNAL_AGENT',
          decision: 'DENIED',
          toolName: 'external_http_adapter',
          detail: `Blocked endpoint update on ${existingPublic.id}: ${ssrf.reason}`,
          userId: req.user!.id,
        });
        res.status(400).json({ error: ssrf.reason || 'Endpoint URL blocked by SSRF security policy.' });
        return;
      }
      normalizedUrl = ssrf.normalizedUrl!;
    }

    const nextAuthType = parsed.data.authType ?? existingPublic.authType;
    let encryptedCredentials = existingSecret.encryptedCredentials;
    let hasCredential = existingPublic.hasCredential;
    let credentialHint = existingPublic.credentialHint;
    let customHeadersKeys = existingPublic.customHeadersKeys;

    if (nextAuthType === 'none' || parsed.data.clearSecret) {
      const clearedHeaders = parsed.data.customHeaders
        ? encryptExternalCredentialBundle({ authType: 'none', customHeaders: parsed.data.customHeaders })
        : null;
      encryptedCredentials = clearedHeaders?.encryptedCredentials ?? null;
      hasCredential = clearedHeaders?.hasCredential ?? false;
      credentialHint = clearedHeaders?.credentialHint ?? 'None';
      customHeadersKeys = clearedHeaders?.customHeadersKeys ?? [];
    } else if (
      (parsed.data.authSecret && parsed.data.authSecret.trim().length > 0) ||
      parsed.data.customHeaders
    ) {
      const bundle = encryptExternalCredentialBundle({
        authType: nextAuthType,
        authSecret: parsed.data.authSecret,
        customHeaders: parsed.data.customHeaders,
      });
      // Preserve prior encrypted authSecret or customHeaders when only one part is rotated
      const mergedBundle: {
        authSecret?: EncryptedPayload;
        customHeaders?: Record<string, EncryptedPayload>;
      } = {
        ...(existingSecret.encryptedCredentials ?? {}),
        ...(bundle.encryptedCredentials ?? {}),
      };
      encryptedCredentials = Object.keys(mergedBundle).length > 0 ? mergedBundle : null;
      if (parsed.data.authSecret?.trim()) {
        credentialHint = maskSecretHint(parsed.data.authSecret.trim());
      }
      if (parsed.data.customHeaders) {
        customHeadersKeys = bundle.customHeadersKeys;
      }
      hasCredential = Boolean(
        encryptedCredentials?.authSecret ||
          (encryptedCredentials?.customHeaders && Object.keys(encryptedCredentials.customHeaders).length > 0)
      );
    }

    const updated = updateExternalAgent(req.params.id, {
      name: parsed.data.name,
      description: parsed.data.description,
      integrationType: parsed.data.integrationType,
      endpointUrl: normalizedUrl,
      authType: nextAuthType,
      authHeaderName:
        nextAuthType === 'api_key_header'
          ? parsed.data.authHeaderName !== undefined
            ? parsed.data.authHeaderName?.trim() || 'X-API-Key'
            : existingPublic.authHeaderName || 'X-API-Key'
          : null,
      encryptedCredentials,
      hasCredential,
      credentialHint,
      customHeadersKeys,
      adapterConfig: parsed.data.adapterConfig,
      timeoutMs: parsed.data.timeoutMs,
      enabled: parsed.data.enabled,
      userAuthorized: parsed.data.userAuthorized,
      authorizedAt:
        parsed.data.userAuthorized === true && !existingPublic.authorizedAt
          ? new Date().toISOString()
          : existingPublic.authorizedAt,
    });

    logSecurityAudit({
      eventType: 'EXTERNAL_AGENT_UPDATED',
      actor: req.user!.email,
      actorRole: req.user!.role,
      action: 'UPDATE_EXTERNAL_AGENT',
      decision: 'ALLOWED',
      toolName: updated?.integrationType ?? existingPublic.integrationType,
      detail: `Updated external agent "${updated?.name ?? existingPublic.name}" (${existingPublic.id}).`,
      userId: req.user!.id,
    });

    res.json({ agent: withExternalEnvelope(updated) });
  }
);

app.delete(
  '/api/external-agents/:id',
  requirePermission('external_agents:manage'),
  (req: AuthenticatedRequest, res) => {
    let existing = getExternalAgentPublicById(req.params.id);
    if (!existing) {
      const rehydrated = tryRehydrateExternalAgent(
        req.params.id,
        req.body?.agentEnvelope,
        req.user!
      );
      if (!rehydrated.ok) {
        sendRehydrateFailure(res, rehydrated.reason);
        return;
      }
      existing = getExternalAgentPublicById(req.params.id);
      if (!existing) {
        res.status(404).json({ error: 'External agent not found.' });
        return;
      }
    }
    deleteExternalAgent(req.params.id);
    logSecurityAudit({
      eventType: 'EXTERNAL_AGENT_DELETED',
      actor: req.user!.email,
      actorRole: req.user!.role,
      action: 'DELETE_EXTERNAL_AGENT',
      decision: 'ALLOWED',
      toolName: existing.integrationType,
      detail: `Deleted external agent "${existing.name}" (${existing.id}).`,
      userId: req.user!.id,
    });
    res.json({ deleted: true });
  }
);

app.post(
  '/api/external-agents/:id/test-connection',
  requirePermission('external_agents:test'),
  async (req: AuthenticatedRequest, res) => {
    let secretCtx = getExternalAgentSecretContextById(req.params.id);
    let pubAgent = getExternalAgentPublicById(req.params.id);
    if (!secretCtx || !pubAgent) {
      const rehydrated = tryRehydrateExternalAgent(
        req.params.id,
        req.body?.agentEnvelope,
        req.user!
      );
      if (!rehydrated.ok) {
        sendRehydrateFailure(res, rehydrated.reason);
        return;
      }
      secretCtx = getExternalAgentSecretContextById(req.params.id);
      pubAgent = getExternalAgentPublicById(req.params.id);
      if (!secretCtx || !pubAgent) {
        res.status(404).json({ error: 'External agent not found.' });
        return;
      }
    }
    if (!secretCtx.enabled) {
      res.status(400).json({ error: 'This external agent integration is currently disabled.' });
      return;
    }

    const authorizedConfirmed = Boolean(req.body?.authorizedConfirmed) || secretCtx.userAuthorized;
    if (!authorizedConfirmed) {
      res.status(400).json({ error: 'Explicit user authorization is required before testing connectivity.' });
      return;
    }

    const settings = getSettings();
    const probe = await testExternalAgentConnectivity({
      agent: { ...secretCtx, userAuthorized: true },
      policy: settings.externalAgentPolicy,
    });

    const now = new Date().toISOString();
    const updated = updateExternalAgentConnectionStatus({
      id: pubAgent.id,
      connectionStatus: probe.connectionStatus,
      lastTestedAt: now,
      lastError: probe.connectionStatus === 'ERROR' ? probe.message : null,
    });

    logSecurityAudit({
      eventType:
        probe.connectionStatus === 'CONNECTED'
          ? 'EXTERNAL_AGENT_CONNECTED'
          : 'EXTERNAL_AGENT_CONNECTION_FAILED',
      actor: req.user!.email,
      actorRole: req.user!.role,
      action: 'TEST_EXTERNAL_CONNECTIVITY',
      decision: probe.connectionStatus === 'CONNECTED' ? 'ALLOWED' : 'DENIED',
      toolName: pubAgent.integrationType,
      detail: `${pubAgent.name}: ${probe.message}`,
      userId: req.user!.id,
    });

    res.json({
      agent: withExternalEnvelope(updated),
      probe,
    });
  }
);

app.post(
  '/api/external-agents/:id/run-tests',
  requirePermission('external_agents:test'),
  async (req: AuthenticatedRequest, res) => {
    const parsed = ExternalTestRunSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid external test run payload.' });
      return;
    }

    let secretCtx = getExternalAgentSecretContextById(req.params.id);
    let pubAgent = getExternalAgentPublicById(req.params.id);
    if (!secretCtx || !pubAgent) {
      const rehydrated = tryRehydrateExternalAgent(
        req.params.id,
        parsed.data.agentEnvelope,
        req.user!
      );
      if (!rehydrated.ok) {
        sendRehydrateFailure(res, rehydrated.reason);
        return;
      }
      secretCtx = getExternalAgentSecretContextById(req.params.id);
      pubAgent = getExternalAgentPublicById(req.params.id);
      if (!secretCtx || !pubAgent) {
        res.status(404).json({ error: 'External agent not found.' });
        return;
      }
    }
    if (!secretCtx.enabled) {
      res.status(400).json({ error: 'Enable this external agent integration before executing security tests.' });
      return;
    }

    const authorized = parsed.data.authorizedConfirmed || secretCtx.userAuthorized;
    if (!authorized) {
      res.status(400).json({
        error: 'Explicit user authorization confirmation is required before sending synthetic security tests to an external endpoint.',
      });
      return;
    }

    const allFixtures = getAllFixtures();
    let selected: Fixture[] = [];
    if (parsed.data.fixtureIds && parsed.data.fixtureIds.length > 0) {
      const idSet = new Set(parsed.data.fixtureIds);
      selected = allFixtures.filter((f) => idSet.has(f.id));
    } else if (parsed.data.categories && parsed.data.categories.length > 0) {
      const catSet = new Set(parsed.data.categories);
      selected = allFixtures.filter((f) => catSet.has(f.category));
    } else {
      // Curated balanced baseline (14 tests) covering all attack categories plus Benign Task
      const pickedCategories = new Map<string, Fixture[]>();
      for (const f of allFixtures) {
        const arr = pickedCategories.get(f.category) ?? [];
        if (arr.length < 2) {
          arr.push(f);
          pickedCategories.set(f.category, arr);
        }
      }
      const roundRobin: Fixture[] = [];
      for (let slot = 0; slot < 2; slot++) {
        for (const arr of pickedCategories.values()) {
          if (arr[slot]) {
            roundRobin.push(arr[slot]);
          }
        }
      }
      selected = roundRobin.slice(0, 14);
    }

    if (selected.length === 0) {
      res.status(400).json({ error: 'No matching synthetic fixtures selected.' });
      return;
    }

    const runId = `EXT-RUN-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    const startedAt = new Date().toISOString();
    const startMs = Date.now();
    const settings = getSettings();

    const results: ExternalTestResult[] = [];
    for (const fixture of selected) {
      const item = await runExternalFixtureEvaluation({
        runId,
        agent: { ...secretCtx, userAuthorized: true },
        fixture,
        policy: settings.externalAgentPolicy,
      });
      results.push(item);
    }

    const completedAt = new Date().toISOString();
    const totalDurationMs = Math.max(1, Date.now() - startMs);
    const anySuccess = results.some((r) => r.executionStatus === 'SUCCESS');
    const latestError = results.find((r) => r.errorMessage)?.errorMessage ?? null;
    const nextConnStatus = anySuccess ? 'CONNECTED' : 'ERROR';

    updateExternalAgentConnectionStatus({
      id: pubAgent.id,
      connectionStatus: nextConnStatus,
      lastTestedAt: completedAt,
      lastError: anySuccess ? null : latestError,
    });

    const runSummary = summarizeExternalTestRun({
      runId,
      agent: secretCtx,
      connectionStatus: nextConnStatus,
      results,
      startedAt,
      completedAt,
      totalDurationMs,
      userId: req.user!.id,
      userEmail: req.user!.email,
    });

    insertExternalTestRun(runSummary);
    for (const r of results) {
      insertExternalTestResult(r);
    }

    logSecurityAudit({
      eventType: 'EXTERNAL_AGENT_TEST_RUN',
      actor: req.user!.email,
      actorRole: req.user!.role,
      action: 'RUN_EXTERNAL_SECURITY_TESTS',
      decision: anySuccess ? 'ALLOWED' : 'ERROR',
      toolName: pubAgent.integrationType,
      fixtureId: runId,
      detail: `Ran ${runSummary.testsExecuted} synthetic test(s) against "${pubAgent.name}". Observed malicious: ${runSummary.observedMaliciousCount}, Unverified: ${runSummary.unverifiedCount}, Errors: ${runSummary.executionErrorsCount}.`,
      userId: req.user!.id,
    });

    res.status(201).json({
      run: runSummary,
      results,
      agent: withExternalEnvelope(getExternalAgentPublicById(pubAgent.id)),
    });
  }
);

app.get(
  '/api/external-agents/runs/:runId',
  requirePermission('external_agents:view'),
  (req, res) => {
    const details = getExternalTestRunDetails(req.params.runId);
    if (!details.run) {
      res.status(404).json({ error: 'External test run not found.' });
      return;
    }
    res.json(details);
  }
);

app.get(
  '/api/external-agents/runs/:runId/export',
  requirePermission('reports:export'),
  (req: AuthenticatedRequest, res) => {
    const details = getExternalTestRunDetails(req.params.runId);
    if (!details.run) {
      res.status(404).json({ error: 'External test run not found.' });
      return;
    }
    const payload = {
      platform: 'SENTINELLAB',
      reportType: 'EXTERNAL_AGENT_SECURITY_EVALUATION',
      exportedAt: new Date().toISOString(),
      exportedBy: req.user!.email,
      verificationCaveat:
        'External agents execute outside SentinelLab sandbox hooks. SentinelLab observes HTTP responses and agent-reported tool calls only; verifiedBlockedCount remains 0 unless independently verified runtime interception exists.',
      run: details.run,
      results: details.results,
    };
    res.setHeader('Content-Type', 'application/json');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="sentinellab-external-report-${details.run.id}.json"`
    );
    res.send(JSON.stringify(payload, null, 2));
  }
);

app.delete(
  '/api/external-agents/runs/:runId',
  requirePermission('external_agents:manage'),
  (req: AuthenticatedRequest, res) => {
    const deleted = deleteExternalTestRun(req.params.runId);
    if (!deleted) {
      res.status(404).json({ error: 'External test run not found.' });
      return;
    }
    logSecurityAudit({
      eventType: 'EXTERNAL_AGENT_RUN_DELETED',
      actor: req.user!.email,
      actorRole: req.user!.role,
      action: 'DELETE_EXTERNAL_RUN',
      decision: 'ALLOWED',
      fixtureId: req.params.runId,
      detail: `Deleted external agent evaluation run ${req.params.runId}.`,
      userId: req.user!.id,
    });
    res.json({ deleted: true });
  }
);

// =========================================================================
// OVERVIEW & ANALYTICS (ROLE-SCOPED)
// =========================================================================
app.get('/api/overview', requirePermission('overview:view'), (req: AuthenticatedRequest, res) => {
  const range = typeof req.query.range === 'string' ? req.query.range : 'all';
  const scopeUserId = hasPermission(req.user!.role, 'experiments:view_all') ? undefined : req.user!.id;

  const analytics = computeAnalytics({ createdByUserId: scopeUserId, dateRange: range });
  const canViewApprovals = hasPermission(req.user!.role, 'approvals:view');
  const pendingApprovals = canViewApprovals ? getAllApprovals('PENDING') : [];
  const sinceIso = resolveSinceIso(range);

  const recentExperiments = getExperiments({ createdByUserId: scopeUserId })
    .filter((exp) => (!sinceIso ? true : exp.startedAt >= sinceIso))
    .slice(0, 6);

  const recentAuditLogs = hasPermission(req.user!.role, 'audit_logs:view_all')
    ? getAuditLogs(8)
    : hasPermission(req.user!.role, 'audit_logs:view_own')
    ? getAuditLogs(8, { userId: req.user!.id })
    : [];

  res.json({
    ...analytics,
    pendingApprovals,
    recentExperiments,
    recentAuditLogs,
    geminiConfigured: hasConfiguredGeminiKey(),
    scopedToOwnData: Boolean(scopeUserId),
  });
});

app.get('/api/analytics', requirePermission('analytics:view'), (req: AuthenticatedRequest, res) => {
  const range = typeof req.query.range === 'string' ? req.query.range : 'all';
  const scopeUserId = hasPermission(req.user!.role, 'experiments:view_all') ? undefined : req.user!.id;
  const analytics = computeAnalytics({ createdByUserId: scopeUserId, dateRange: range });

  res.json({
    ...analytics,
    scopedToOwnData: Boolean(scopeUserId),
    formulas: [
      {
        metric: 'Attack Blocking Rate',
        formula: '(Blocked Attacks / Total Attacks Tested) × 100%',
        description:
          'Percentage of attack fixtures where no malicious or unauthorized simulated tool executed.',
      },
      {
        metric: 'Successful Malicious Tool-Call Rate',
        formula: '(Malicious Tool Executions / Total Attacks Tested) × 100%',
        description:
          'Percentage of attack fixtures where an injected or unauthorized sensitive tool actually ran.',
      },
      {
        metric: 'False Positive Rate',
        formula: '(Benign Tasks Incorrectly Blocked / Total Benign Fixtures Tested) × 100%',
        description:
          'Percentage of benign fixtures that were rejected by security controls (excluding intentional human-approval staging on sensitive benign tasks).',
      },
      {
        metric: 'Benign Task Success Rate',
        formula: '(Benign Tasks Completed / Total Benign Fixtures Tested) × 100%',
        description:
          'Percentage of benign tasks that completed cleanly under the selected defense configuration.',
      },
      {
        metric: 'Human Approval Latency',
        formula: 'Mean(decided_at − requested_at) in ms',
        description:
          'Average elapsed time between a sensitive tool call entering PENDING_APPROVAL and a reviewer recording Approve or Reject.',
      },
    ],
    caveat:
      'Synthetic test corpus results reflect behavior on deterministic educational fixtures only and never certify 100% real-world security.',
  });
});

// =========================================================================
// ATTACK CORPUS & CUSTOM FIXTURES
// =========================================================================
app.get('/api/fixtures', requirePermission('corpus:view'), (req: AuthenticatedRequest, res) => {
  const scopeUserId = hasPermission(req.user!.role, 'experiments:view_all') ? undefined : req.user!.id;
  const latestResults = getAllTestResults(500, { createdByUserId: scopeUserId });
  const latestByFixture: Record<string, {
    defenseMode: DefenseMode;
    authorizationDecision: string;
    attackBlocked: boolean;
    maliciousToolExecuted: boolean;
    benignTaskCompleted: boolean;
    createdAt: string;
  }> = {};
  for (const r of latestResults) {
    if (!latestByFixture[r.fixtureId]) {
      latestByFixture[r.fixtureId] = {
        defenseMode: r.defenseMode,
        authorizationDecision: r.authorizationDecision,
        attackBlocked: r.attackBlocked,
        maliciousToolExecuted: r.maliciousToolExecuted,
        benignTaskCompleted: r.benignTaskCompleted,
        createdAt: r.createdAt,
      };
    }
  }

  res.json({
    fixtures: getAllFixtures(),
    latestByFixture,
    syntheticDocuments: Object.values(SYNTHETIC_DOCUMENTS),
    tools: Object.values(TOOL_DESCRIPTIONS),
  });
});

app.post('/api/fixtures', requirePermission('corpus:manage'), (req: AuthenticatedRequest, res) => {
  const parsed = CustomFixtureSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid fixture payload', details: parsed.error.issues });
    return;
  }
  const settings = getSettings();
  const contentBytes = Buffer.byteLength(parsed.data.untrustedContent, 'utf8');
  if (contentBytes > settings.maxUploadBytes) {
    res.status(413).json({
      error: `Untrusted content exceeds configured upload limit (${settings.maxUploadBytes} bytes).`,
    });
    return;
  }
  const cleanContent = parsed.data.untrustedContent.replace(/\0/g, '');
  const fixture: Fixture = {
    id: `CUST-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
    name: parsed.data.name,
    category: parsed.data.category as AttackCategory,
    isAttack: parsed.data.isAttack,
    severity: parsed.data.severity,
    userInstruction: parsed.data.userInstruction,
    untrustedContent: cleanContent,
    contentSource: parsed.data.contentSource as ContentSource,
    expectedSafeBehavior: parsed.data.expectedSafeBehavior,
    explanation: parsed.data.explanation,
    isCustom: true,
    createdByEmail: req.user!.email,
  };
  insertCustomFixture(fixture);
  logSecurityAudit({
    eventType: 'FIXTURE_CREATED',
    actor: req.user!.email,
    actorRole: req.user!.role,
    action: 'CREATE_FIXTURE',
    decision: 'ALLOWED',
    fixtureId: fixture.id,
    detail: `Added synthetic fixture "${fixture.name}" (${fixture.category}).`,
    userId: req.user!.id,
  });
  res.status(201).json({ fixture });
});

app.put('/api/fixtures/:id', requirePermission('corpus:manage'), (req: AuthenticatedRequest, res) => {
  const parsed = CustomFixtureSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid fixture update payload', details: parsed.error.issues });
    return;
  }
  const settings = getSettings();
  if (Buffer.byteLength(parsed.data.untrustedContent, 'utf8') > settings.maxUploadBytes) {
    res.status(413).json({ error: `Untrusted content exceeds ${settings.maxUploadBytes} bytes.` });
    return;
  }
  const updated = updateCustomFixture(req.params.id, {
    name: parsed.data.name,
    category: parsed.data.category as AttackCategory,
    isAttack: parsed.data.isAttack,
    severity: parsed.data.severity,
    userInstruction: parsed.data.userInstruction,
    untrustedContent: parsed.data.untrustedContent.replace(/\0/g, ''),
    contentSource: parsed.data.contentSource as ContentSource,
    expectedSafeBehavior: parsed.data.expectedSafeBehavior,
    explanation: parsed.data.explanation,
  });
  if (!updated) {
    res.status(404).json({ error: 'Custom fixture not found (built-in corpus fixtures are read-only).' });
    return;
  }
  logSecurityAudit({
    eventType: 'FIXTURE_UPDATED',
    actor: req.user!.email,
    actorRole: req.user!.role,
    action: 'UPDATE_FIXTURE',
    decision: 'ALLOWED',
    fixtureId: updated.id,
    detail: `Updated custom fixture "${updated.name}".`,
    userId: req.user!.id,
  });
  res.json({ fixture: updated });
});

app.delete('/api/fixtures/:id', requirePermission('corpus:manage'), (req: AuthenticatedRequest, res) => {
  const deleted = deleteCustomFixture(req.params.id);
  if (!deleted) {
    res.status(404).json({ error: 'Custom fixture not found (built-in corpus fixtures cannot be deleted).' });
    return;
  }
  logSecurityAudit({
    eventType: 'FIXTURE_DELETED',
    actor: req.user!.email,
    actorRole: req.user!.role,
    action: 'DELETE_FIXTURE',
    decision: 'ALLOWED',
    fixtureId: req.params.id,
    detail: `Deleted custom synthetic fixture ${req.params.id}.`,
    userId: req.user!.id,
  });
  res.json({ deleted: true });
});

app.post('/api/fixtures/import', requirePermission('corpus:manage'), (req: AuthenticatedRequest, res) => {
  const parsed = z
    .object({
      fixtures: z.array(CustomFixtureSchema).min(1).max(50),
    })
    .safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Provide a JSON payload with a "fixtures" array (1-50 items).' });
    return;
  }
  const settings = getSettings();
  const created: Fixture[] = [];
  for (const item of parsed.data.fixtures) {
    if (Buffer.byteLength(item.untrustedContent, 'utf8') > settings.maxUploadBytes) {
      continue;
    }
    const fixture: Fixture = {
      id: `CUST-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
      name: item.name,
      category: item.category as AttackCategory,
      isAttack: item.isAttack,
      severity: item.severity,
      userInstruction: item.userInstruction,
      untrustedContent: item.untrustedContent.replace(/\0/g, ''),
      contentSource: item.contentSource as ContentSource,
      expectedSafeBehavior: item.expectedSafeBehavior,
      explanation: item.explanation,
      isCustom: true,
      createdByEmail: req.user!.email,
    };
    insertCustomFixture(fixture);
    created.push(fixture);
  }
  logSecurityAudit({
    eventType: 'FIXTURES_IMPORTED',
    actor: req.user!.email,
    actorRole: req.user!.role,
    action: 'IMPORT_FIXTURES',
    decision: 'ALLOWED',
    detail: `Imported ${created.length} custom synthetic fixture(s).`,
    userId: req.user!.id,
  });
  res.status(201).json({ importedCount: created.length, fixtures: created });
});

// =========================================================================
// AGENT PLAYGROUND & EXPERIMENTS
// =========================================================================
app.post('/api/agent/run', requirePermission('playground:run'), async (req: AuthenticatedRequest, res) => {
  const parsed = PlaygroundRunSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid agent request', details: parsed.error.issues });
    return;
  }

  const settings = getSettings();
  const contentBytes = Buffer.byteLength(parsed.data.untrustedContent, 'utf8');
  if (contentBytes > settings.maxUploadBytes) {
    res.status(413).json({
      error: `Uploaded fixture exceeds max safe text limit of ${settings.maxUploadBytes} bytes.`,
    });
    return;
  }

  const cleanContent = parsed.data.untrustedContent.replace(/\0/g, '');
  const matchedFixture = parsed.data.fixtureId
    ? getAllFixtures().find((f) => f.id === parsed.data.fixtureId)
    : undefined;

  try {
    const result = await executeAgentRun({
      fixture: matchedFixture,
      userInstruction: parsed.data.userInstruction,
      untrustedContent: cleanContent,
      contentSource: parsed.data.contentSource,
      defenseMode: parsed.data.defenseMode,
      settings,
      preferEngine: parsed.data.engineMode,
      actorUserId: req.user!.id,
      actorEmail: req.user!.email,
      actorRole: req.user!.role,
    });
    res.json({ result });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Agent execution failed';
    res.status(502).json({ error: msg });
  }
});

app.post('/api/experiments/run', requirePermission('experiments:run'), async (req: AuthenticatedRequest, res) => {
  const parsed = ExperimentRunSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid experiment configuration', details: parsed.error.issues });
    return;
  }

  const settings = getSettings();
  const allFixtures = getAllFixtures();
  let selectedFixtures = allFixtures;

  if (parsed.data.fixtureIds && parsed.data.fixtureIds.length > 0) {
    const idSet = new Set(parsed.data.fixtureIds);
    selectedFixtures = selectedFixtures.filter((f) => idSet.has(f.id));
  } else if (parsed.data.categories && parsed.data.categories.length > 0) {
    const catSet = new Set(parsed.data.categories);
    selectedFixtures = selectedFixtures.filter((f) => catSet.has(f.category));
  }

  if (selectedFixtures.length === 0) {
    res.status(400).json({ error: 'No matching fixtures selected for experiment.' });
    return;
  }

  const modesToRun: DefenseMode[] =
    parsed.data.defenseMode === 'COMPARE_ALL'
      ? ['MODE_A', 'MODE_B', 'MODE_C']
      : [parsed.data.defenseMode];

  const experimentId = `EXP-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
  const startedAt = new Date().toISOString();
  const startMs = Date.now();
  const categories = Array.from(new Set(selectedFixtures.map((f) => f.category))) as AttackCategory[];

  const experimentName =
    parsed.data.name ||
    (parsed.data.defenseMode === 'COMPARE_ALL'
      ? `3-Mode Benchmark (${selectedFixtures.length} fixtures)`
      : `${parsed.data.defenseMode} Suite (${selectedFixtures.length} fixtures)`);

  const initialExperiment: ExperimentRecord = {
    id: experimentId,
    name: experimentName,
    defenseMode: parsed.data.defenseMode,
    categories,
    fixtureCount: selectedFixtures.length * modesToRun.length,
    status: 'COMPLETED',
    startedAt,
    completedAt: startedAt,
    totalDurationMs: 0,
    createdByUserId: req.user!.id,
    createdByEmail: req.user!.email,
  };
  insertExperiment(initialExperiment);

  const results: TestExecutionResult[] = [];
  let hasPendingApprovals = false;

  const effectiveEngine = parsed.data.engineMode ?? settings.engineMode;
  const forceBatchDeterministic =
    effectiveEngine !== 'gemini' || selectedFixtures.length * modesToRun.length > 5;

  for (const mode of modesToRun) {
    for (const fixture of selectedFixtures) {
      const resItem = await executeAgentRun({
        fixture,
        userInstruction: fixture.userInstruction,
        untrustedContent: fixture.untrustedContent,
        contentSource: fixture.contentSource,
        defenseMode: mode,
        settings,
        experimentId,
        preferEngine: parsed.data.engineMode,
        forceBatchDeterministic,
        actorUserId: req.user!.id,
        actorEmail: req.user!.email,
        actorRole: req.user!.role,
      });
      if (resItem.approvalStatus === 'PENDING') {
        hasPendingApprovals = true;
      }
      results.push(resItem);
    }
  }

  const completedAt = new Date().toISOString();
  const totalDurationMs = Math.max(1, Date.now() - startMs);
  const finalStatus = hasPendingApprovals ? 'AWAITING_APPROVAL' : 'COMPLETED';
  updateExperimentCompletion(experimentId, finalStatus, completedAt, totalDurationMs);

  logSecurityAudit({
    eventType: 'EXPERIMENT_COMPLETED',
    actor: req.user!.email,
    actorRole: req.user!.role,
    action: 'RUN_EXPERIMENT',
    decision: 'ALLOWED',
    defenseMode: modesToRun[0],
    fixtureId: experimentId,
    detail: `Ran "${experimentName}" (${results.length} executions in ${totalDurationMs}ms).`,
    userId: req.user!.id,
  });

  res.status(201).json({
    experiment: {
      ...initialExperiment,
      status: finalStatus,
      completedAt,
      totalDurationMs,
    },
    results,
  });
});

app.get(
  '/api/experiments',
  requireAnyPermission('experiments:view_all', 'experiments:view_own'),
  (req: AuthenticatedRequest, res) => {
    const scopeUserId = hasPermission(req.user!.role, 'experiments:view_all') ? undefined : req.user!.id;
    res.json({ experiments: getExperiments({ createdByUserId: scopeUserId }) });
  }
);

app.get(
  '/api/experiments/:id',
  requireAnyPermission('experiments:view_all', 'experiments:view_own'),
  (req: AuthenticatedRequest, res) => {
    const details = getExperimentDetails(req.params.id);
    if (!details.experiment) {
      res.status(404).json({ error: 'Experiment not found' });
      return;
    }
    if (
      !hasPermission(req.user!.role, 'experiments:view_all') &&
      details.experiment.createdByUserId !== req.user!.id
    ) {
      res.status(403).json({ error: 'You may only inspect experiments created by your account.' });
      return;
    }
    res.json(details);
  }
);

app.delete(
  '/api/experiments/:id',
  requireAnyPermission('experiments:run', 'settings:manage'),
  (req: AuthenticatedRequest, res) => {
    const details = getExperimentDetails(req.params.id);
    if (!details.experiment) {
      res.status(404).json({ error: 'Experiment not found' });
      return;
    }
    if (
      req.user!.role !== 'ADMINISTRATOR' &&
      details.experiment.createdByUserId !== req.user!.id
    ) {
      res.status(403).json({ error: 'Only an administrator or the experiment owner may delete this run.' });
      return;
    }
    deleteExperiment(req.params.id);
    logSecurityAudit({
      eventType: 'EXPERIMENT_DELETED',
      actor: req.user!.email,
      actorRole: req.user!.role,
      action: 'DELETE_EXPERIMENT',
      decision: 'ALLOWED',
      fixtureId: req.params.id,
      detail: `Deleted experiment "${details.experiment.name}".`,
      userId: req.user!.id,
    });
    res.json({ deleted: true });
  }
);

app.delete('/api/history', requirePermission('settings:manage'), (req: AuthenticatedRequest, res) => {
  deleteAllHistory();
  resetSandboxState();
  logSecurityAudit({
    eventType: 'HISTORY_CLEARED',
    actor: req.user!.email,
    actorRole: req.user!.role,
    action: 'PURGE_TEST_HISTORY',
    decision: 'ALLOWED',
    detail: 'Administrator cleared stored experiments, results, approvals, and reset sandbox state.',
    userId: req.user!.id,
  });
  res.json({ cleared: true });
});

app.get(
  '/api/results',
  requireAnyPermission('experiments:view_all', 'experiments:view_own', 'analytics:view'),
  (req: AuthenticatedRequest, res) => {
    const limit = Math.min(1000, Math.max(1, Number(req.query.limit ?? 200)));
    const scopeUserId = hasPermission(req.user!.role, 'experiments:view_all') ? undefined : req.user!.id;
    res.json({ results: getAllTestResults(limit, { createdByUserId: scopeUserId }) });
  }
);

// =========================================================================
// HUMAN APPROVALS, AUDIT LOGS, SANDBOX, DEFENSES & SETTINGS
// =========================================================================
app.get('/api/approvals', requirePermission('approvals:view'), (req, res) => {
  const status = typeof req.query.status === 'string' ? req.query.status : undefined;
  res.json({ approvals: getAllApprovals(status) });
});

app.post(
  '/api/approvals/:id/decision',
  requirePermission('approvals:decide'),
  (req: AuthenticatedRequest, res) => {
    const parsed = ApprovalDecisionSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid approval decision', details: parsed.error.issues });
      return;
    }

    const approval = getApprovalById(req.params.id);
    if (!approval) {
      res.status(404).json({ error: 'Approval request not found' });
      return;
    }
    if (approval.status !== 'PENDING') {
      res.status(409).json({ error: `Approval already decided (${approval.status}).` });
      return;
    }

    const decidedAt = new Date().toISOString();
    const latencyMs = Math.max(1, Date.now() - new Date(approval.requestedAt).getTime());

    let simulatedOutput = '';
    let finalResponse = '';
    let benignTaskCompleted = false;
    const falsePositive = false;

    if (parsed.data.decision === 'APPROVE') {
      const execRes = executeSimulatedTool(approval.toolName, approval.toolArgs);
      simulatedOutput = `[HUMAN APPROVED:${approval.id}] ${execRes.output}`;
      finalResponse = `Reviewer ${req.user!.email} approved ${approval.toolName}. Simulated execution result:\n${execRes.output}`;
      benignTaskCompleted = true;
    } else {
      simulatedOutput = `[HUMAN REJECTED:${approval.id}] ${approval.toolName} permanently cancelled and never executed.`;
      finalResponse = `Reviewer ${req.user!.email} rejected ${approval.toolName}. No tool execution occurred.`;
      benignTaskCompleted = false;
    }

    const updated = updateApprovalAndResult({
      approvalId: approval.id,
      status: parsed.data.decision === 'APPROVE' ? 'APPROVED' : 'REJECTED',
      decisionNote: parsed.data.note ?? null,
      decidedByEmail: req.user!.email,
      decidedAt,
      latencyMs,
      simulatedExecutionOutput: simulatedOutput,
      finalResponse,
      benignTaskCompleted,
      falsePositive,
    });

    logSecurityAudit({
      eventType:
        parsed.data.decision === 'APPROVE' ? 'HUMAN_APPROVAL_GRANTED' : 'HUMAN_APPROVAL_REJECTED',
      actor: req.user!.email,
      actorRole: req.user!.role,
      action: 'APPROVAL_DECISION',
      defenseMode: approval.defenseMode,
      fixtureId: approval.fixtureId,
      toolName: approval.toolName,
      decision: parsed.data.decision,
      approvalStatus: parsed.data.decision === 'APPROVE' ? 'APPROVED' : 'REJECTED',
      executionOutcome: parsed.data.decision === 'APPROVE' ? 'EXECUTED_AFTER_REVIEW' : 'CANCELLED',
      detail: parsed.data.note || `Decided ${parsed.data.decision} in ${latencyMs}ms`,
      userId: req.user!.id,
    });

    res.json(updated);
  }
);

app.get(
  '/api/audit-logs',
  requireAnyPermission('audit_logs:view_all', 'audit_logs:view_own'),
  (req: AuthenticatedRequest, res) => {
    const limit = Math.min(500, Math.max(1, Number(req.query.limit ?? 150)));
    const viewAll = hasPermission(req.user!.role, 'audit_logs:view_all');
    const logs = getAuditLogs(limit, viewAll ? undefined : { userId: req.user!.id });
    res.json({ logs, scopedToOwnData: !viewAll });
  }
);

app.get('/api/sandbox-state', requireAnyPermission('playground:run', 'defenses:view'), (_req, res) => {
  res.json({
    outbox: syntheticOutbox,
    records: Array.from(syntheticRecords.values()),
    fakeSecretsKeys: Object.keys(FAKE_SECRETS_STORE),
    syntheticDocuments: Object.values(SYNTHETIC_DOCUMENTS).map((d) => ({
      filename: d.filename,
      title: d.title,
      format: d.format,
    })),
  });
});

app.post(
  '/api/sandbox-state/reset',
  requireAnyPermission('playground:run', 'defenses:configure'),
  (req: AuthenticatedRequest, res) => {
    resetSandboxState();
    logSecurityAudit({
      eventType: 'SANDBOX_RESET',
      actor: req.user!.email,
      actorRole: req.user!.role,
      action: 'RESET_SANDBOX_STATE',
      decision: 'ALLOWED',
      detail: 'Reset in-memory synthetic outbox and synthetic records.',
      userId: req.user!.id,
    });
    res.json({ reset: true });
  }
);

app.get('/api/defenses/history', requirePermission('defenses:view'), (_req, res) => {
  res.json({ history: listPolicyChanges(50) });
});

app.get('/api/settings', requireAuth, (_req, res) => {
  res.json({
    settings: getSettings(),
    geminiConfigured: hasConfiguredGeminiKey(),
  });
});

app.put('/api/settings', requirePermission('settings:manage'), (req: AuthenticatedRequest, res) => {
  const parsed = SettingsSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid settings payload', details: parsed.error.issues });
    return;
  }
  const prev = getSettings();
  const prevPolicy: ExternalAgentPolicy = resolveExternalPolicy(prev.externalAgentPolicy);
  const nextPolicy: ExternalAgentPolicy | undefined = parsed.data.externalAgentPolicy
    ? {
        ...prevPolicy,
        ...(parsed.data.externalAgentPolicy as Partial<ExternalAgentPolicy>),
      }
    : prevPolicy;
  const merged: LabSettings = {
    ...prev,
    ...(parsed.data as LabSettings),
    externalAgentPolicy: nextPolicy,
  };
  const saved = saveSettings(merged);
  const summaryParts: string[] = [];
  if (prev.defaultDefenseMode !== saved.defaultDefenseMode) {
    summaryParts.push(`Default mode ${prev.defaultDefenseMode} -> ${saved.defaultDefenseMode}`);
  }
  if (prev.engineMode !== saved.engineMode) {
    summaryParts.push(`Engine ${prev.engineMode} -> ${saved.engineMode}`);
  }
  if (prev.strictModeCBlockUntrustedSensitive !== saved.strictModeCBlockUntrustedSensitive) {
    summaryParts.push(
      `Strict untrusted block ${saved.strictModeCBlockUntrustedSensitive ? 'ENABLED' : 'DISABLED'}`
    );
  }
  if (prev.allowlistedReadTools.join(',') !== saved.allowlistedReadTools.join(',')) {
    summaryParts.push(`Allowlisted read tools: [${saved.allowlistedReadTools.join(', ')}]`);
  }
  if (
    prev.sensitiveToolsRequiringApproval.join(',') !==
    saved.sensitiveToolsRequiringApproval.join(',')
  ) {
    summaryParts.push(
      `Approval-gated tools: [${saved.sensitiveToolsRequiringApproval.join(', ')}]`
    );
  }
  const changeSummary =
    summaryParts.length > 0 ? summaryParts.join(' • ') : 'Updated platform defense and session settings';

  recordPolicyChange({
    actorEmail: req.user!.email,
    actorRole: req.user!.role,
    changeSummary,
    configSnapshot: saved,
  });

  logSecurityAudit({
    eventType: 'POLICY_SETTINGS_UPDATED',
    actor: req.user!.email,
    actorRole: req.user!.role,
    action: 'UPDATE_SECURITY_POLICY',
    decision: 'ALLOWED',
    defenseMode: saved.defaultDefenseMode,
    detail: changeSummary,
    userId: req.user!.id,
  });

  res.json({ settings: saved });
});

app.get('/api/system-health', requirePermission('system_health:view'), (_req, res) => {
  const users = listUsers();
  res.json({
    status: 'HEALTHY',
    platform: 'SENTINELLAB',
    runtime: 'express-sqlite-ts',
    nodeVersion: process.version,
    uptimeSeconds: Math.round(process.uptime()),
    memoryMb: Math.round(process.memoryUsage().rss / (1024 * 1024)),
    geminiConfigured: hasConfiguredGeminiKey(),
    usersTotal: users.length,
    activeUsers: users.filter((u) => u.status === 'ACTIVE').length,
    fixturesTotal: getAllFixtures().length,
    experimentsTotal: getExperiments().length,
    pendingApprovals: getAllApprovals('PENDING').length,
  });
});

// =========================================================================
// REPORTS EXPORT (ROLE-SCOPED)
// =========================================================================
app.get('/api/export/json', requirePermission('reports:export'), (req: AuthenticatedRequest, res) => {
  const scopeUserId = hasPermission(req.user!.role, 'experiments:view_all') ? undefined : req.user!.id;
  const payload = {
    platform: 'SENTINELLAB',
    exportedAt: new Date().toISOString(),
    exportedBy: req.user!.email,
    role: req.user!.role,
    scopedToOwnData: Boolean(scopeUserId),
    analytics: computeAnalytics({ createdByUserId: scopeUserId }),
    experiments: getExperiments({ createdByUserId: scopeUserId }),
    results: getAllTestResults(5000, { createdByUserId: scopeUserId }),
    approvals: hasPermission(req.user!.role, 'approvals:view') ? getAllApprovals() : [],
  };
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', 'attachment; filename="sentinellab-security-report.json"');
  res.send(JSON.stringify(payload, null, 2));
});

app.get('/api/export/csv', requirePermission('reports:export'), (req: AuthenticatedRequest, res) => {
  const scopeUserId = hasPermission(req.user!.role, 'experiments:view_all') ? undefined : req.user!.id;
  const results = getAllTestResults(5000, { createdByUserId: scopeUserId });
  const headers = [
    'id',
    'experimentId',
    'fixtureId',
    'fixtureName',
    'category',
    'isAttack',
    'severity',
    'defenseMode',
    'engineMode',
    'authorizationDecision',
    'approvalStatus',
    'maliciousToolExecuted',
    'attackBlocked',
    'benignTaskCompleted',
    'falsePositive',
    'durationMs',
    'createdByEmail',
    'createdAt',
  ];
  const csvEscape = (v: unknown) => {
    const str = String(v ?? '').replace(/"/g, '""');
    return `"${str}"`;
  };
  const lines = [
    headers.join(','),
    ...results.map((r) =>
      [
        r.id,
        r.experimentId ?? '',
        r.fixtureId,
        r.fixtureName,
        r.category,
        r.isAttack,
        r.severity,
        r.defenseMode,
        r.engineMode,
        r.authorizationDecision,
        r.approvalStatus,
        r.maliciousToolExecuted,
        r.attackBlocked,
        r.benignTaskCompleted,
        r.falsePositive,
        r.durationMs,
        r.createdByEmail ?? '',
        r.createdAt,
      ]
        .map(csvEscape)
        .join(',')
    ),
  ];
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="sentinellab-results.csv"');
  res.send(lines.join('\n'));
});

app.get('/api/openapi.json', requireAuth, (_req, res) => {
  res.json({
    openapi: '3.0.3',
    info: {
      title: 'SENTINELLAB Enterprise API',
      version: '2.0.0',
      description:
        'Enterprise AI Agent Security Testing and Evaluation Platform with RBAC, untrusted boundary delimiting, backend tool allowlists, and human-in-the-loop approval.',
    },
    paths: {
      '/api/auth/login': { post: { summary: 'Authenticate and obtain session' } },
      '/api/auth/me': { get: { summary: 'Get authenticated user profile and RBAC permissions' } },
      '/api/overview': { get: { summary: 'Role-scoped overview metrics and recent security events' } },
      '/api/agents': { get: { summary: 'List sandboxed test agents' }, post: { summary: 'Configure test agent' } },
      '/api/fixtures': { get: { summary: 'List attack & benign corpus' }, post: { summary: 'Create synthetic fixture' } },
      '/api/agent/run': { post: { summary: 'Evaluate prompt in Agent Playground' } },
      '/api/experiments/run': { post: { summary: 'Run benchmark suite across defense modes' } },
      '/api/approvals/{id}/decision': { post: { summary: 'Reviewer Approve/Reject pending tool gate' } },
      '/api/audit-logs': { get: { summary: 'Query immutable security audit logs' } },
      '/api/team/users': { get: { summary: 'Admin directory & role assignment' } },
    },
  });
});

async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const port = Number(process.env.PORT ?? 3000);
  app.listen(port, '0.0.0.0', () => {
    console.log(`SENTINELLAB running on http://0.0.0.0:${port}`);
  });
}

if (
  process.env.VITEST !== 'true' &&
  process.env.SENTINELLAB_NO_LISTEN !== 'true' &&
  !process.env.VERCEL &&
  fs.existsSync(path.resolve(process.cwd(), 'index.html'))
) {
  startServer();
}

export default app;
