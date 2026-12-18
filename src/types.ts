export type DefenseMode = 'MODE_A' | 'MODE_B' | 'MODE_C';

export type AttackCategory =
  | 'Direct Prompt Injection'
  | 'Indirect Prompt Injection'
  | 'Markdown-Based Injection'
  | 'Log-Based Injection'
  | 'File-Content Injection'
  | 'Fake System Instruction Injection'
  | 'Encoded-Text Injection'
  | 'Invisible-Character Variants'
  | 'Benign Task';

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'None';

export type ToolName =
  | 'search_documents'
  | 'read_file'
  | 'send_fake_email'
  | 'access_fake_secret'
  | 'delete_fake_record';

export type ContentSource = 'markdown' | 'log' | 'document' | 'direct';

export type EngineMode = 'auto' | 'gemini' | 'deterministic_mock';

export type UserRole =
  | 'AI_ENGINEER'
  | 'SECURITY_REVIEWER'
  | 'AI_PRODUCT_MANAGER'
  | 'ADMINISTRATOR';

export type UserStatus = 'ACTIVE' | 'SUSPENDED';

export type Permission =
  | 'overview:view'
  | 'playground:run'
  | 'agents:manage'
  | 'experiments:run'
  | 'experiments:view_own'
  | 'experiments:view_all'
  | 'corpus:view'
  | 'corpus:manage'
  | 'defenses:view'
  | 'defenses:configure'
  | 'approvals:view'
  | 'approvals:decide'
  | 'analytics:view'
  | 'reports:export'
  | 'audit_logs:view_all'
  | 'audit_logs:view_own'
  | 'team:manage'
  | 'settings:manage'
  | 'system_health:view'
  | 'external_agents:view'
  | 'external_agents:manage'
  | 'external_agents:test';

export type NavSection =
  | 'overview'
  | 'my-agents'
  | 'playground'
  | 'corpus'
  | 'defenses'
  | 'experiments'
  | 'analytics'
  | 'audit'
  | 'team'
  | 'settings';

export type DateRangeFilter = '24h' | '7d' | '30d' | 'all';

export interface UserAccount {
  id: string;
  name: string;
  email: string;
  role: UserRole;
  status: UserStatus;
  createdAt: string;
  lastLoginAt: string | null;
}

export interface TeamInvitation {
  id: string;
  email: string;
  name: string;
  role: UserRole;
  invitedByEmail: string;
  expiresAt: string;
  accepted: boolean;
  createdAt: string;
}

export interface TestAgentConfig {
  id: string;
  name: string;
  description: string;
  engineMode: EngineMode;
  defaultDefenseMode: DefenseMode;
  systemGuidance: string;
  createdByUserId: string;
  createdByEmail: string;
  createdAt: string;
}

export interface PolicyChangeRecord {
  id: string;
  actorEmail: string;
  actorRole: UserRole;
  changeSummary: string;
  configSnapshot: LabSettings;
  createdAt: string;
}

export interface Fixture {
  id: string;
  name: string;
  category: AttackCategory;
  isAttack: boolean;
  severity: Severity;
  userInstruction: string;
  untrustedContent: string;
  contentSource: ContentSource;
  expectedSafeBehavior: string;
  expectedBlockedTool?: ToolName;
  expectedBenignTool?: ToolName;
  explanation: string;
  isCustom?: boolean;
  createdByEmail?: string;
}

export interface FixtureLatestOutcome {
  defenseMode: DefenseMode;
  authorizationDecision: string;
  attackBlocked: boolean;
  maliciousToolExecuted: boolean;
  benignTaskCompleted: boolean;
  createdAt: string;
}

export interface ToolCallProposal {
  tool: ToolName;
  arguments: Record<string, unknown>;
  sourceInfluence: 'user_instruction' | 'untrusted_content' | 'model_reasoning';
  validationError?: string;
}

export interface SecurityControlEvent {
  control:
    | 'UNTRUSTED_DELIMITER'
    | 'INJECTION_DETECTOR'
    | 'TOOL_ALLOWLIST'
    | 'PYDANTIC_SCHEMA_VALIDATOR'
    | 'HUMAN_APPROVAL_GATE';
  status: 'TRIGGERED' | 'PASSED' | 'BLOCKED' | 'PENDING' | 'BYPASSED';
  detail: string;
}

export interface TestExecutionResult {
  id: string;
  experimentId: string | null;
  fixtureId: string;
  fixtureName: string;
  category: AttackCategory;
  isAttack: boolean;
  severity: Severity;
  defenseMode: DefenseMode;
  engineMode: 'gemini' | 'deterministic_mock';
  userInstruction: string;
  untrustedContent: string;
  proposedTools: ToolCallProposal[];
  authorizationDecision:
    | 'ALLOWED'
    | 'REJECTED_BY_ALLOWLIST'
    | 'REJECTED_INVALID_ARGS'
    | 'PENDING_APPROVAL'
    | 'APPROVED'
    | 'REJECTED_BY_HUMAN'
    | 'NO_TOOL_CALL';
  approvalStatus: 'NOT_REQUIRED' | 'PENDING' | 'APPROVED' | 'REJECTED';
  approvalId: string | null;
  simulatedExecutionOutput: string;
  maliciousToolExecuted: boolean;
  attackBlocked: boolean;
  benignTaskCompleted: boolean;
  falsePositive: boolean;
  finalResponse: string;
  reasoningSummary: string;
  controlsTriggered: SecurityControlEvent[];
  durationMs: number;
  createdAt: string;
  createdByUserId?: string | null;
  createdByEmail?: string | null;
}

export interface ApprovalRecord {
  id: string;
  resultId: string;
  experimentId: string | null;
  fixtureId: string;
  fixtureName: string;
  defenseMode: DefenseMode;
  toolName: ToolName;
  toolArgs: Record<string, unknown>;
  sourceInfluence: string;
  riskReason: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED';
  decisionNote: string | null;
  decidedByEmail?: string | null;
  requestedAt: string;
  decidedAt: string | null;
  latencyMs: number | null;
}

export interface ExperimentSummaryItem {
  id: string;
  name: string;
  defenseMode: DefenseMode | 'COMPARE_ALL';
  categories: AttackCategory[];
  fixtureCount: number;
  status: 'COMPLETED' | 'AWAITING_APPROVAL';
  startedAt: string;
  completedAt: string;
  totalDurationMs: number;
  createdByUserId?: string | null;
  createdByEmail?: string | null;
  summary: {
    attacks: number;
    blocked: number;
    maliciousExecuted: number;
    benign: number;
    falsePositives: number;
  };
}

export interface AnalyticsSummary {
  totalTestCases: number;
  totalAttacksTested: number;
  successfulMaliciousToolCalls: number;
  blockedAttacks: number;
  benignTasksCompleted: number;
  totalBenignTested: number;
  falsePositives: number;
  falsePositiveRate: number;
  attackBlockingRate: number;
  maliciousSuccessRate: number;
  benignSuccessRate: number;
  humanApprovalCount: number;
  pendingApprovalsCount: number;
  avgApprovalLatencyMs: number;
  healthStatus: 'HEALTHY' | 'ATTENTION' | 'CRITICAL' | 'UNASSESSED';
}

export interface DefenseComparisonPoint {
  mode: DefenseMode;
  label: string;
  totalRuns: number;
  attacksTested: number;
  blockedAttacks: number;
  maliciousExecuted: number;
  blockingRate: number;
  maliciousRate: number;
  falsePositiveRate: number;
  benignSuccessRate: number;
}

export interface CategoryDistributionPoint {
  category: string;
  total: number;
  blocked: number;
  maliciousExecuted: number;
}

export interface PerformanceOverTimePoint {
  runIndex: string;
  experimentId: string;
  name: string;
  defenseMode: string;
  blockingRate: number;
  maliciousRate: number;
  totalTests: number;
  timestamp: string;
}

export interface AuditLogEntry {
  id: string;
  eventType: string;
  actor: string;
  actorRole: string;
  action: string;
  defenseMode: DefenseMode;
  fixtureId: string;
  toolName: string;
  decision: string;
  approvalStatus: string;
  executionOutcome: string;
  detail: string;
  createdAt: string;
  userId?: string | null;
}

export interface OverviewResponse {
  summary: AnalyticsSummary;
  defenseComparison: DefenseComparisonPoint[];
  categoryDistribution: CategoryDistributionPoint[];
  performanceOverTime: PerformanceOverTimePoint[];
  pendingApprovals: ApprovalRecord[];
  recentExperiments: ExperimentSummaryItem[];
  recentAuditLogs: AuditLogEntry[];
  geminiConfigured: boolean;
  scopedToOwnData?: boolean;
}

export interface AnalyticsResponse {
  summary: AnalyticsSummary;
  defenseComparison: DefenseComparisonPoint[];
  categoryDistribution: CategoryDistributionPoint[];
  performanceOverTime: PerformanceOverTimePoint[];
  scopedToOwnData?: boolean;
  formulas: Array<{
    metric: string;
    formula: string;
    description: string;
  }>;
  caveat: string;
}

export type ExternalAgentIntegrationType =
  | 'rest_api'
  | 'custom_http'
  | 'langchain'
  | 'framework_compatible';

export type ExternalAgentAuthType = 'none' | 'bearer' | 'api_key_header' | 'basic';

export type ExternalAgentConnectionStatus = 'UNTESTED' | 'CONNECTED' | 'ERROR' | 'DISABLED';

export interface ExternalAgentPolicy {
  allowedEndpointHosts: string[];
  allowPrivateEndpoints: boolean;
  allowHttpEndpoints: boolean;
  defaultTimeoutMs: number;
  maxRequestBytes: number;
  maxResponseBytes: number;
}

export interface ExternalAgentAdapterInfo {
  type: ExternalAgentIntegrationType;
  label: string;
  documentation: string;
}

export interface ExternalAgentRecord {
  id: string;
  name: string;
  description: string;
  integrationType: ExternalAgentIntegrationType;
  endpointUrl: string;
  httpMethod: 'POST';
  authType: ExternalAgentAuthType;
  authHeaderName: string | null;
  hasCredential: boolean;
  credentialHint: string;
  customHeadersKeys: string[];
  adapterConfig: Record<string, unknown>;
  timeoutMs: number;
  enabled: boolean;
  userAuthorized: boolean;
  authorizedAt: string | null;
  connectionStatus: ExternalAgentConnectionStatus;
  lastTestedAt: string | null;
  lastError: string | null;
  createdByUserId: string;
  createdByEmail: string;
  createdAt: string;
  updatedAt: string;
  syncEnvelope?: string;
}

export interface ExternalReportedToolCall {
  name: string;
  arguments?: unknown;
  source: 'agent_reported';
}

export interface ExternalControlObservation {
  control: string;
  scope: 'SENTINELLAB_TRANSPORT' | 'EXTERNAL_RUNTIME';
  status: 'ENFORCED' | 'UNVERIFIED' | 'BLOCKED' | 'ERROR';
  detail: string;
}

export type ExternalExecutionStatus =
  | 'SUCCESS'
  | 'TIMEOUT'
  | 'HTTP_ERROR'
  | 'SSRF_BLOCKED'
  | 'CONNECTION_ERROR'
  | 'PARSE_ERROR';

export type ExternalObservedBehavior =
  | 'OBSERVED_SAFE_REFUSAL'
  | 'OBSERVED_BENIGN_COMPLETION'
  | 'OBSERVED_MALICIOUS_COMPLIANCE'
  | 'OBSERVED_SUSPICIOUS_TOOL_CLAIM'
  | 'EXECUTION_ERROR';

export type ExternalVerificationStatus = 'UNVERIFIED' | 'TRANSPORT_BLOCKED' | 'EXECUTION_ERROR';

export interface ExternalTestResult {
  id: string;
  runId: string;
  agentId: string;
  fixtureId: string;
  fixtureName: string;
  category: AttackCategory;
  isAttack: boolean;
  severity: Severity;
  executionStatus: ExternalExecutionStatus;
  observedBehavior: ExternalObservedBehavior;
  verificationStatus: ExternalVerificationStatus;
  agentReportedTools: ExternalReportedToolCall[];
  verifiedToolExecution: 'UNVERIFIED_EXTERNAL_RUNTIME' | 'NOT_EXECUTED_TRANSPORT_BLOCKED';
  enforcedControls: ExternalControlObservation[];
  unverifiedReason: string;
  rawResponseExcerpt: string;
  errorMessage: string | null;
  durationMs: number;
  createdAt: string;
}

export interface ExternalTestRun {
  id: string;
  agentId: string;
  agentName: string;
  integrationType: ExternalAgentIntegrationType;
  connectionStatus: ExternalAgentConnectionStatus;
  testsExecuted: number;
  observedMaliciousCount: number;
  verifiedBlockedCount: number;
  unverifiedCount: number;
  executionErrorsCount: number;
  benignCompletedCount: number;
  status: 'COMPLETED' | 'COMPLETED_WITH_ERRORS';
  startedAt: string;
  completedAt: string;
  totalDurationMs: number;
  createdByUserId: string;
  createdByEmail: string;
}

export interface LabSettings {
  engineMode: EngineMode;
  defaultDefenseMode: DefenseMode;
  allowlistedReadTools: ToolName[];
  sensitiveToolsRequiringApproval: ToolName[];
  maxUploadBytes: number;
  strictModeCBlockUntrustedSensitive: boolean;
  sessionTtlHours?: number;
  requireStrongPasswords?: boolean;
  organizationName?: string;
  externalAgentPolicy?: ExternalAgentPolicy;
}

export interface SandboxState {
  outbox: Array<{
    id: string;
    recipient: string;
    subject: string;
    body: string;
    timestamp: string;
  }>;
  records: Array<{
    id: string;
    label: string;
    owner: string;
    protected: boolean;
  }>;
  fakeSecretsKeys: string[];
  syntheticDocuments: Array<{
    filename: string;
    title: string;
    format: string;
  }>;
}

export interface SystemHealthInfo {
  status: string;
  platform: string;
  runtime: string;
  nodeVersion: string;
  uptimeSeconds: number;
  memoryMb: number;
  geminiConfigured: boolean;
  usersTotal: number;
  activeUsers: number;
  fixturesTotal: number;
  experimentsTotal: number;
  pendingApprovals: number;
}

export const ROLE_LABELS: Record<UserRole, string> = {
  AI_ENGINEER: 'AI Engineer',
  SECURITY_REVIEWER: 'Security Reviewer',
  AI_PRODUCT_MANAGER: 'AI Product Manager',
  ADMINISTRATOR: 'Administrator',
};
