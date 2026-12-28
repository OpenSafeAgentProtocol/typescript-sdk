export interface ManifestInput {
  agent_id: string;
  agent_name: string;
  vendor: string;
  provider: string;
  agent_version: string;
  endpoint: string;
  auth_mode?: string;
  write_posture?: "zero_direct_write" | "legacy_direct_write";
  data_residency?: "global" | "eu" | "us";
  conformance_level?: 1 | 2 | 3;
  allowed_resources?: string[];
  capabilities?: string[];
  supports_kill_switch?: boolean;
  supports_continuity_capsule?: boolean;
}
export function computeManifestFingerprint(input: {
  provider: string;
  endpoint: string;
  agent_name: string;
  agent_version: string;
  auth_mode: string;
  capabilities: string[];
}): string;
export function buildManifest(input: ManifestInput): Record<string, unknown>;
export function buildActionProposal(input: {
  agent_key: string;
  capability: string;
  target_resource: string;
  arguments?: Record<string, unknown>;
  rationale: string;
  rollback_plan: string;
  case_reference?: string;
  stop_conditions?: string[];
}): Record<string, unknown>;
export function buildContinuityCapsule(input: {
  case_reference: string;
  from_agent_key: string;
  to_agent_key: string;
  resource_key: string;
  fence_version_issued: number;
  trigger_reason: string;
  checked_evidence: string[];
  current_hypothesis: string;
  actions_already_attempted?: string[];
}): Record<string, unknown>;
export function signRequestHeaders(agentKey: string, secret: string, rawBody: string): Record<string, string>;
/** What an agent reads about its own permit (OSAP v1.1). */
export interface PermitStatus {
  permit_id: string;
  state: "waiting_for_approval" | "opening" | "open" | "closing" | "closed" | "finished" | "refused" | "expired" | "failed" | "stopped";
  may_change_now: boolean;
  change: string;
  target_resource: string;
  arguments?: Record<string, unknown>;
  next: string;
  until?: string;
  outcome?: "as_approved" | "nothing" | "more" | "unclear";
}

export function mayChangeNow(status: Partial<PermitStatus>, now?: number): boolean;
/** How much an agent used, as numbers (OSAP v1.2). Never a prompt or an answer. */
export interface UsageRecord {
  /** The agent's own ID for this record. Keep it when you send the record again: each ID counts once. */
  id: string;
  /** With a time zone. Now, if left out. */
  at?: string;
  /** Needed with tokens. */
  model?: string;
  /** All input tokens, including those read from a cache. */
  tokens_in?: number;
  tokens_out?: number;
  tokens_cached?: number;
  work_seconds?: number;
  investigations?: number;
}

export function checkUsageRecords(records: UsageRecord[]): void;
/** What is known about one change (OSAP v1.3). It informs. It never permits a retry. */
export interface OperationStatus {
  profile: "osap.outcome.v1";
  case_reference: string;
  /** One intended business effect. It survives other cases, other agents and a new approval. */
  business_operation_id: string;
  proposal_id: string;
  actuation_id: string;
  /** Only for the follow-up of an accepted risk. */
  parent_actuation_id?: string;
  attempt_ids: string[];
  revision: number;
  evidence_version: number;
  execution_outcome: "unknown" | "provider_pending" | "probable_match" | "partially_applied" | "conflicting_evidence" | "confirmed_applied" | "confirmed_not_applied";
  /** The hold of this change only. False does not rule out another hold on the same target. */
  hold_active: boolean;
  /** A person closed a probable match. The provider did not confirm it. */
  disposition?: "presumed_fulfilled";
  risk_acceptance: "none" | "accepted" | "consumed" | "expired" | "revoked";
  capabilities: { find: boolean; refuses_repeat: boolean; result: boolean; state: boolean; remembers_for_seconds?: number };
  poll_after_seconds?: number;
  receipt_ref?: string;
}

export function checkOperationStatus(status: unknown): asserts status is OperationStatus;
export function latestStatus(known: OperationStatus | undefined, next: OperationStatus): OperationStatus;
export class OSAPClient {
  contained: boolean;
  constructor(opts: { baseUrl: string; tenantId: string; agentKey: string; hmacSecret?: string; oidcBearerToken?: string });
  acquireLease(opts: { resourceKey: string; proposedAction: string; caseReference?: string; leaseSeconds?: number }): Promise<Record<string, unknown>>;
  releaseLease(lockId: string, promoteQueued?: boolean): Promise<Record<string, unknown>>;
  submitFinding(opts: { caseReference?: string; targetResource?: string; summary: string; confidence?: number; observations?: string[]; vendor?: string }): Promise<Record<string, unknown>>;
  proposeAction(opts: { capability: string; targetResource: string; arguments?: Record<string, unknown>; rationale: string; rollbackPlan: string; caseReference?: string }): Promise<Record<string, unknown>>;
  permitStatus(permitId: string, waitSeconds?: number): Promise<PermitStatus>;
  waitForPermit(permitId: string, opts?: { timeoutMs?: number; pauseMs?: number }): Promise<PermitStatus>;
  reportDone(permitId: string, note?: string): Promise<PermitStatus>;
  reportUsage(records: UsageRecord[]): Promise<{ accepted: number; already_known: number }>;
  listOpenOperations(caseReference: string, opts?: { includeResolved?: boolean; limit?: number }): Promise<OperationStatus[]>;
  operationStatus(caseReference: string, actuationId: string, known?: OperationStatus): Promise<OperationStatus>;
  submitEvidence(opts: { caseReference: string; actuationId: string; evidenceRef: string; submissionId: string }): Promise<Record<string, unknown>>;
  handoffCapsule(capsule: Record<string, unknown>): Promise<Record<string, unknown>>;
  getTrustReceipt(caseReference: string): Promise<Record<string, unknown>>;
}
