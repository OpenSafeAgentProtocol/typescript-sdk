import crypto from "node:crypto";
import { isDeepStrictEqual } from "node:util";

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

export interface ActionProposalInput {
  agent_key: string;
  capability: string;
  target_resource: string;
  arguments?: Record<string, unknown>;
  rationale: string;
  rollback_plan: string;
  case_reference?: string;
  stop_conditions?: string[];
}

export function computeManifestFingerprint(input: {
  provider: string;
  endpoint: string;
  agent_name: string;
  agent_version: string;
  auth_mode: string;
  capabilities: string[];
}): string {
  const canonical = JSON.stringify({
    agent_name: String(input.agent_name || "").trim(),
    agent_version: String(input.agent_version || "").trim(),
    auth_mode: String(input.auth_mode || "").trim().toLowerCase(),
    capabilities: [...(input.capabilities || [])].map((c) => String(c).trim()).filter(Boolean).sort(),
    endpoint: String(input.endpoint || "").trim().replace(/\/+$/, "").toLowerCase(),
    provider: String(input.provider || "").trim().toLowerCase(),
  });
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

export function buildManifest(input: ManifestInput) {
  const authMode = input.auth_mode ?? "entra_federated";
  const caps = input.capabilities ?? [];
  const endpoint = input.endpoint.replace(/\/+$/, "");
  return {
    osap_version: "1.0" as const,
    agent_id: input.agent_id,
    agent_name: input.agent_name,
    vendor: input.vendor,
    provider: input.provider,
    agent_version: input.agent_version,
    endpoint,
    auth_mode: authMode,
    write_posture: input.write_posture ?? "zero_direct_write",
    data_residency: input.data_residency ?? "global",
    conformance_level: input.conformance_level ?? 2,
    allowed_resources: input.allowed_resources ?? [],
    capabilities: caps,
    supports_kill_switch: input.supports_kill_switch ?? true,
    supports_continuity_capsule: input.supports_continuity_capsule ?? false,
    manifest_fingerprint: computeManifestFingerprint({
      provider: input.provider,
      endpoint,
      agent_name: input.agent_name,
      agent_version: input.agent_version,
      auth_mode: authMode,
      capabilities: caps,
    }),
  };
}

export function buildActionProposal(input: ActionProposalInput) {
  return {
    agent_key: input.agent_key,
    capability: input.capability,
    target_resource: input.target_resource,
    arguments: input.arguments ?? {},
    rationale: input.rationale,
    rollback_plan: input.rollback_plan,
    case_reference: input.case_reference ?? "",
    stop_conditions: input.stop_conditions ?? [],
    idempotency_key: crypto.randomBytes(16).toString("hex"),
  };
}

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
}) {
  return {
    capsule_id: `cap_${crypto.randomBytes(8).toString("hex")}`,
    case_reference: input.case_reference,
    from_agent_key: input.from_agent_key,
    to_agent_key: input.to_agent_key,
    resource_key: input.resource_key,
    fence_version_issued: input.fence_version_issued,
    trigger_reason: input.trigger_reason,
    checked_evidence: input.checked_evidence,
    actions_already_attempted: input.actions_already_attempted ?? [],
    current_hypothesis: input.current_hypothesis,
    must_verify_before_write: true as const,
  };
}

export function signRequestHeaders(agentKey: string, secret: string, rawBody: string): Record<string, string> {
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(12).toString("hex");
  const sig = crypto.createHmac("sha256", secret).update(`${ts}.${rawBody}`, "utf8").digest("hex");
  return {
    "Content-Type": "application/json",
    "X-OSAP-Agent": agentKey,
    "X-OSAP-Timestamp": ts,
    "X-OSAP-Nonce": nonce,
    "X-OSAP-Signature": `sha256=${sig}`,
  };
}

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

/** True only while the agent's own permit is open. Check it right before the change. */
export function mayChangeNow(status: Partial<PermitStatus>, now: number = Date.now()): boolean {
  const until = /(Z|[+-]\d\d:\d\d)$/.test(status.until ?? "") ? Date.parse(status.until!) : NaN;
  return status.may_change_now === true && status.state === "open" && now < until;
}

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

const USAGE_FIELDS = new Set(["id", "at", "model", "tokens_in", "tokens_out", "tokens_cached", "work_seconds", "investigations"]);

/** Throws before anything is sent when a record has an unknown field, no ID, no use, or tokens without a model. (v1.2) */
export function checkUsageRecords(records: UsageRecord[]): void {
  if (records.length < 1 || records.length > 500) throw new Error("One usage report holds 1 to 500 records.");
  for (const record of records) {
    const unknown = Object.keys(record).filter((k) => !USAGE_FIELDS.has(k));
    if (unknown.length) throw new Error(`Unknown field in a usage record: ${unknown.join(", ")}. Send numbers only, never a prompt or an answer.`);
    if (!record.id) throw new Error("Every usage record needs an 'id' of your own. Keep it when you send the record again.");
    const tokens = record.tokens_in !== undefined || record.tokens_out !== undefined;
    if ((tokens || record.tokens_cached !== undefined) && !record.model) throw new Error("A usage record with tokens needs a 'model'.");
    if (!tokens && record.work_seconds === undefined && record.investigations === undefined) throw new Error("A usage record needs tokens, work_seconds or investigations.");
  }
}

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

const OUTCOME_PROFILE = "osap.outcome.v1";
const OUTCOME_ID = /^[A-Za-z0-9][A-Za-z0-9._:/@#-]{0,127}$/;
const UNSETTLED = ["unknown", "provider_pending", "partially_applied", "conflicting_evidence"];
const OUTCOMES = [...UNSETTLED, "probable_match", "confirmed_applied", "confirmed_not_applied"];
const wholeNumber = (value: unknown, least: number): boolean => Number.isInteger(value) && (value as number) >= least;

/** Throws when a status is incomplete or contradicts itself, for example an open outcome without a hold. An unknown field is no error, and permits nothing. (v1.3) */
export function checkOperationStatus(status: any): asserts status is OperationStatus {
  const need = (ok: boolean, what: string) => {
    if (!ok) throw new Error(`UNRELIABLE_OUTCOME: The operation status can't be relied on: ${what}. Make no conflicting change.`);
  };
  const isId = (value: unknown) => typeof value === "string" && OUTCOME_ID.test(value);
  need(typeof status === "object" && status !== null && status.profile === OUTCOME_PROFILE, `it does not name the profile ${OUTCOME_PROFILE}`);
  need(typeof status.case_reference === "string" && status.case_reference.length >= 1 && status.case_reference.length <= 128, "case_reference is missing or wrong");
  for (const key of ["business_operation_id", "proposal_id", "actuation_id"]) need(isId(status[key]), `${key} is missing or wrong`);
  const attempts = status.attempt_ids;
  need(Array.isArray(attempts) && attempts.every(isId) && new Set(attempts).size === attempts.length, "attempt_ids is missing or wrong");
  need(wholeNumber(status.revision, 1) && wholeNumber(status.evidence_version, 0), "revision or evidence_version is missing or wrong");
  need(status.poll_after_seconds === undefined || wholeNumber(status.poll_after_seconds, 1), "poll_after_seconds is wrong");
  const { execution_outcome: outcome, hold_active: hold, risk_acceptance: risk, capabilities: able } = status;
  need(OUTCOMES.includes(outcome), "its execution_outcome is not known");
  need(typeof hold === "boolean", "hold_active is missing or wrong");
  need(hold || !UNSETTLED.includes(outcome), "the outcome is open and there is no hold");
  need(status.disposition === (outcome === "probable_match" && !hold ? "presumed_fulfilled" : undefined), "its disposition does not fit the outcome");
  need(["none", "accepted", "consumed", "expired", "revoked"].includes(risk) && (risk !== "accepted" || outcome === "unknown"), "its risk_acceptance does not fit the outcome");
  need(typeof able === "object" && able !== null && ["find", "refuses_repeat", "result", "state"].every((k) => typeof able[k] === "boolean")
    && (able.remembers_for_seconds === undefined || wholeNumber(able.remembers_for_seconds, 1)), "capabilities is missing or wrong");
}

/** The newer of two statuses of one change. The same revision with other content is an error. (v1.3) */
export function latestStatus(known: OperationStatus | undefined, next: OperationStatus): OperationStatus {
  checkOperationStatus(next);
  if (known === undefined) return next;
  checkOperationStatus(known);
  if (known.actuation_id !== next.actuation_id) throw new Error("UNRELIABLE_OUTCOME: These are statuses of two different actuations.");
  if (known.revision === next.revision && !isDeepStrictEqual(known, next)) throw new Error(`UNRELIABLE_OUTCOME: Revision ${next.revision} came twice with different content. Stop and tell a person.`);
  return next.revision > known.revision ? next : known;
}

export class OSAPClient {
  private readonly baseUrl: string;
  private readonly tenantId: string;
  private readonly agentKey: string;
  private readonly hmacSecret?: string;
  private readonly oidcBearerToken?: string;
  public contained = false;

  constructor(opts: { baseUrl: string; tenantId: string; agentKey: string; hmacSecret?: string; oidcBearerToken?: string }) {
    this.baseUrl = opts.baseUrl.replace(/\/+$/, "");
    this.tenantId = opts.tenantId;
    this.agentKey = opts.agentKey;
    this.hmacSecret = opts.hmacSecret;
    this.oidcBearerToken = opts.oidcBearerToken;
  }

  private async request(method: "GET" | "POST", path: string, payload?: Record<string, unknown>) {
    if (this.contained && method !== "GET") throw new Error("HTTP 403 CONTAINED: Agent halted by kill-switch.");
    const raw = payload !== undefined ? JSON.stringify(payload) : "";
    let headers: Record<string, string>;
    if (this.hmacSecret) {
      headers = signRequestHeaders(this.agentKey, this.hmacSecret, raw);
    } else if (this.oidcBearerToken) {
      headers = { "Content-Type": "application/json", Authorization: `Bearer ${this.oidcBearerToken}`, "X-OSAP-Agent": this.agentKey };
    } else {
      throw new Error("OSAPClient requires hmacSecret or oidcBearerToken.");
    }
    const resp = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: method === "GET" ? undefined : raw,
      redirect: "error",
    });
    const txt = await resp.text();
    if (!resp.ok) {
      if (txt.includes("CONTAINED") || txt.includes("EXTERNAL_AGENT_BLOCKED")) this.contained = true;
      throw new Error(`HTTP ${resp.status}: ${txt}`);
    }
    return txt ? JSON.parse(txt) : {};
  }

  async acquireLease(opts: { resourceKey: string; proposedAction: string; caseReference?: string; leaseSeconds?: number }) {
    return this.request("POST", `/osap/v1/${this.tenantId}/leases/acquire`, {
      agent_key: this.agentKey,
      resource_key: opts.resourceKey,
      proposed_action: opts.proposedAction,
      case_reference: opts.caseReference ?? "",
      lease_seconds: opts.leaseSeconds ?? 90,
    });
  }

  async releaseLease(lockId: string, promoteQueued = false) {
    return this.request("POST", `/osap/v1/${this.tenantId}/leases/${encodeURIComponent(lockId)}/release`, {
      agent_key: this.agentKey,
      promote_queued: promoteQueued,
    });
  }

  async submitFinding(opts: { caseReference?: string; targetResource?: string; summary: string; confidence?: number; observations?: string[]; vendor?: string }) {
    if (!opts.caseReference && !opts.targetResource) {
      throw new Error("submitFinding requires caseReference or targetResource.");
    }
    const payload: Record<string, unknown> = {
      agent_key: this.agentKey,
      vendor: opts.vendor ?? "",
      summary: opts.summary,
      confidence: opts.confidence ?? 0.8,
      observations: opts.observations ?? [],
      trust: "untrusted_external_agent_output",
    };
    if (opts.caseReference) payload.case_reference = opts.caseReference;
    if (opts.targetResource) payload.target_resource = opts.targetResource;
    return this.request("POST", `/osap/v1/${this.tenantId}/findings`, payload);
  }

  async proposeAction(opts: {
    capability: string;
    targetResource: string;
    arguments?: Record<string, unknown>;
    rationale: string;
    rollbackPlan: string;
    caseReference?: string;
  }) {
    const proposal = buildActionProposal({
      agent_key: this.agentKey,
      capability: opts.capability,
      target_resource: opts.targetResource,
      arguments: opts.arguments,
      rationale: opts.rationale,
      rollback_plan: opts.rollbackPlan,
      case_reference: opts.caseReference,
    });
    return this.request("POST", `/osap/v1/${this.tenantId}/actions/propose`, proposal);
  }

  /** May this agent make its approved change now? (v1.1) */
  async permitStatus(permitId: string, waitSeconds: number = 0): Promise<PermitStatus> {
    const wait = waitSeconds ? `?wait=${Math.max(0, Math.min(20, Math.floor(waitSeconds)))}` : "";
    return this.request("GET", `/osap/v1/${this.tenantId}/permits/${encodeURIComponent(permitId)}${wait}`);
  }

  /** Wait for the approval and for the access. Throws when there will be none. (v1.1) */
  async waitForPermit(permitId: string, opts: { timeoutMs?: number; pauseMs?: number } = {}): Promise<PermitStatus> {
    const end = Date.now() + (opts.timeoutMs ?? 900_000);
    for (;;) {
      const status = await this.permitStatus(permitId, 20);
      if (mayChangeNow(status)) return status;
      if (status.state !== "waiting_for_approval" && status.state !== "opening") throw new Error(`PERMIT_ENDED: ${status.next || status.state}`);
      if (Date.now() >= end) throw new Error("PERMIT_TIMEOUT: Nobody approved the change in time.");
      await new Promise((resolve) => setTimeout(resolve, opts.pauseMs ?? 5_000));
    }
  }

  /** End the permit. The access closes at once. Call it also when the change was not made. (v1.1) */
  async reportDone(permitId: string, note: string = ""): Promise<PermitStatus> {
    return this.request("POST", `/osap/v1/${this.tenantId}/permits/${encodeURIComponent(permitId)}/done`, { note });
  }

  /** Say how much this agent used. After an error, send the same records with the same IDs again: each ID counts once. (v1.2) */
  async reportUsage(records: UsageRecord[]): Promise<{ accepted: number; already_known: number }> {
    checkUsageRecords(records);
    return this.request("POST", `/osap/v1/${this.tenantId}/usage`, { records });
  }

  /**
   * Every change of a case whose outcome is still open, from all pages. (v1.3)
   * An empty list means that the control plane said so. Everything else throws, and then you make no conflicting change.
   * After a lost answer, ask with includeResolved: the change may already be settled. Not finding it is no reason to ask again for the change.
   */
  async listOpenOperations(caseReference: string, opts: { includeResolved?: boolean; limit?: number } = {}): Promise<OperationStatus[]> {
    const ask = { case_reference: caseReference, include_resolved: opts.includeResolved ?? false, limit: Math.max(1, Math.min(100, Math.floor(opts.limit ?? 25))) };
    // An expired cursor means: start again.
    restart: for (let round = 0; round < 3; round++) {
      const found: OperationStatus[] = [];
      const used = new Set<string>();
      let cursor: string | undefined;
      for (;;) {
        let page: any;
        try {
          page = await this.request("POST", `/osap/v1/${this.tenantId}/operations/list`, cursor ? { ...ask, cursor } : ask);
        } catch (error) {
          if (cursor && String((error as Error).message).startsWith("HTTP 410:")) continue restart;
          throw error;
        }
        if (page?.profile !== OUTCOME_PROFILE || !Array.isArray(page.operations)) {
          throw new Error(`UNRELIABLE_OUTCOME: The list of open operations does not name the profile ${OUTCOME_PROFILE}. It does not say that nothing is open.`);
        }
        for (const operation of page.operations) {
          checkOperationStatus(operation);
          if (operation.case_reference !== caseReference || (found.length && operation.actuation_id <= found[found.length - 1].actuation_id)) {
            throw new Error("UNRELIABLE_OUTCOME: The list of open operations shows another case, or is out of order.");
          }
          found.push(operation);
        }
        if (page.next_cursor === undefined) return found;
        if (typeof page.next_cursor !== "string" || !page.next_cursor || used.has(page.next_cursor) || used.size >= 1000) {
          throw new Error("UNRELIABLE_OUTCOME: The list of open operations does not come to an end.");
        }
        used.add(page.next_cursor);
        cursor = page.next_cursor;
      }
    }
    throw new Error("UNRELIABLE_OUTCOME: The list of open operations changed again and again while it was read.");
  }

  /** Did this change happen? Give the status that you already have as `known`: an older answer never replaces it. (v1.3) */
  async operationStatus(caseReference: string, actuationId: string, known?: OperationStatus): Promise<OperationStatus> {
    const status = await this.request("POST", `/osap/v1/${this.tenantId}/operations/status`, { case_reference: caseReference, actuation_id: actuationId });
    checkOperationStatus(status);
    if (status.case_reference !== caseReference || status.actuation_id !== actuationId) throw new Error("UNRELIABLE_OUTCOME: The answer is about another operation than the one asked for.");
    return latestStatus(known, status);
  }

  /** Point to evidence with a reference that the control plane issued. It settles nothing. After an error, send the same submissionId again. (v1.3) */
  async submitEvidence(opts: { caseReference: string; actuationId: string; evidenceRef: string; submissionId: string }): Promise<Record<string, unknown>> {
    const answer = await this.request("POST", `/osap/v1/${this.tenantId}/operations/evidence`, {
      case_reference: opts.caseReference, actuation_id: opts.actuationId, evidence_ref: opts.evidenceRef, submission_id: opts.submissionId,
    });
    if (answer?.profile !== OUTCOME_PROFILE || answer.actuation_id !== opts.actuationId || answer.submission_id !== opts.submissionId || answer.status !== "accepted_for_review") {
      throw new Error("UNRELIABLE_OUTCOME: The control plane did not confirm this evidence.");
    }
    return answer;
  }

  async handoffCapsule(capsule: Record<string, unknown>) {
    return this.request("POST", `/osap/v1/${this.tenantId}/capsules/handoff`, capsule);
  }

  async getTrustReceipt(caseReference: string) {
    return this.request("GET", `/osap/v1/${this.tenantId}/receipts/${encodeURIComponent(caseReference)}`);
  }
}
