import { computeParamsHash, redactParams } from "./core/canonical.ts";
import { verifyApprovalToken, verifyPolicySnapshot } from "./core/crypto.ts";
import { evaluatePolicy } from "./core/policy.ts";
import type {
  CoreEvaluationResult,
  CounterCheckPlan,
  DecisionOutcome,
  FailMode,
  JwksDocument,
  PolicyDocument,
  PolicyRule,
  RiskTag,
} from "./core/types.ts";
import type { ApprovalRecord, ApprovalStatus, CallerContext } from "./webhooks.ts";

export interface NonceStore {
  consumeNonce(jti: string, ttlSeconds: number): Promise<boolean>;
}

export interface LimitryClientOptions {
  apiKey: string;
  baseUrl?: string;
  environment?: string;
  expectedIssuer?: string;
  expectedProjectId?: string;
  cache?: {
    refreshIntervalMs?: number;
    maxStaleMs?: number;
    maxTenants?: number;
  };
  timeoutMs?: number;
  nonceStore?: NonceStore;
  auditLocalDecisions?: boolean;
  fetch?: typeof globalThis.fetch;
  onTransportError?: (
    error: unknown,
    context: { operation: string; action?: string; tenantId?: string },
  ) => void;
}

export interface ActionDefinition<
  TParams extends Record<string, unknown> = Record<string, unknown>,
> {
  action: string;
  riskTags: ReadonlyArray<RiskTag>;
  failMode: FailMode;
  redactPaths?: ReadonlyArray<string>;
  summary?: (params: TParams) => string;
}

export function defineAction<TParams extends Record<string, unknown> = Record<string, unknown>>(
  options: Omit<ActionDefinition<TParams>, "failMode"> & { failMode?: FailMode },
): ActionDefinition<TParams> {
  return {
    ...options,
    failMode: options.failMode ?? "closed",
  };
}

export interface EvaluateInput<TParams extends Record<string, unknown> = Record<string, unknown>> {
  action: string | ActionDefinition<TParams>;
  tenantId: string;
  params?: TParams;
  caller: CallerContext;
  environment?: string;
  resourceScope?: string;
  idempotencyKey?: string;
  approvalToken?: string;
  failMode?: FailMode;
  summary?: string;
  requestId?: string;
}

export type GuardDecision =
  | {
      decision: "allow";
      reasonCode: string;
      matchedRuleId?: string;
      policyVersion?: number;
      approval?: {
        approvalId: string;
        approverRef: string;
        jti: string;
      };
      counter?: {
        ruleId: string;
        current: number;
        max: number;
        windowSeconds: number;
      };
      meta: {
        evaluatedLocally: boolean;
        latencyMs: number;
        degraded?: boolean;
      };
    }
  | {
      decision: "deny";
      reasonCode: string;
      message: string;
      matchedRuleId?: string;
      policyVersion?: number;
      counter?: {
        ruleId: string;
        current: number;
        max: number;
        windowSeconds: number;
        retryAfterSeconds?: number;
      };
      meta: {
        evaluatedLocally: boolean;
        latencyMs: number;
        degraded?: boolean;
      };
    }
  | {
      decision: "require_approval";
      reasonCode: string;
      message: string;
      matchedRuleId?: string;
      policyVersion?: number;
      approval: {
        id: string;
        status: "pending";
        action: string;
        paramsHash: string;
        summary: string;
        expiresAt: string;
      };
      meta: {
        evaluatedLocally: boolean;
        latencyMs: number;
      };
    };

export interface ApprovalsClient {
  list(query: {
    tenantId: string;
    status?: ApprovalStatus;
    action?: string;
    limit?: number;
    cursor?: string;
  }): Promise<{ items: ReadonlyArray<ApprovalRecord>; nextCursor?: string }>;

  get(approvalId: string, options: { tenantId: string }): Promise<ApprovalRecord>;

  approve(
    approvalId: string,
    input: {
      tenantId: string;
      approverRef: string;
      note?: string;
      ttlSeconds?: number;
    },
  ): Promise<{
    approval: ApprovalRecord;
    approvalToken: string;
    expiresAt: string;
  }>;

  deny(
    approvalId: string,
    input: {
      tenantId: string;
      approverRef: string;
      reason?: string;
    },
  ): Promise<{ approval: ApprovalRecord }>;
}

export interface TenantPoliciesClient {
  get(tenantId: string): Promise<{
    policy: PolicyDocument | null;
    effectivePolicy: PolicyDocument;
    projectDefaultVersion: number;
  }>;

  upsert(
    tenantId: string,
    input: {
      rules: ReadonlyArray<PolicyRule>;
      defaultEffect?: DecisionOutcome;
      expectedVersion?: number;
      updatedBy?: string;
    },
  ): Promise<{ policy: PolicyDocument }>;

  reset(tenantId: string): Promise<{ reset: true }>;

  simulate(
    tenantId: string,
    input: {
      action: string;
      riskTags?: ReadonlyArray<RiskTag>;
      params?: Record<string, unknown>;
      caller: CallerContext;
      environment?: string;
      candidateRules?: ReadonlyArray<PolicyRule>;
    },
  ): Promise<CoreEvaluationResult>;
}

export interface LimitryClient {
  evaluate<TParams extends Record<string, unknown> = Record<string, unknown>>(
    input: EvaluateInput<TParams>,
  ): Promise<GuardDecision>;
  sync(options?: { tenantId?: string }): Promise<void>;
  flush(): Promise<void>;
  close(): Promise<void>;
  readonly approvals: ApprovalsClient;
  readonly tenantPolicies: TenantPoliciesClient;
}

export class LimitryApiError extends Error {
  readonly status: number;
  readonly code?: string;

  constructor(status: number, message: string, code?: string) {
    super(message);
    this.name = "LimitryApiError";
    this.status = status;
    this.code = code;
  }
}

interface CachedSnapshot {
  policy: PolicyDocument | null;
  fetchedAtMs: number;
  etag?: string;
}

interface AuditEventPayload {
  tenantId: string;
  action: string;
  decision: DecisionOutcome;
  reasonCode: string;
  matchedRuleId?: string;
  callerId: string;
  callerType: string;
  environment: string;
  evaluatedLocally: boolean;
  timestamp: string;
}

const DEFAULT_BASE_URL = "https://api.limitry.com";
const DEFAULT_REFRESH_INTERVAL_MS = 30_000;
const DEFAULT_MAX_STALE_MS = 300_000;
const DEFAULT_MAX_TENANTS = 1_000;
const DEFAULT_TIMEOUT_MS = 3_000;
const AUDIT_FLUSH_BATCH_SIZE = 50;

function nowMs(): number {
  return typeof performance !== "undefined" ? performance.now() : Date.now();
}

export function createLimitry(options: LimitryClientOptions): LimitryClient {
  const baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
  const defaultEnvironment = options.environment ?? "production";
  const refreshIntervalMs = options.cache?.refreshIntervalMs ?? DEFAULT_REFRESH_INTERVAL_MS;
  const maxStaleMs = options.cache?.maxStaleMs ?? DEFAULT_MAX_STALE_MS;
  const maxTenants = options.cache?.maxTenants ?? DEFAULT_MAX_TENANTS;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const auditLocalDecisions = options.auditLocalDecisions ?? false;

  let jwksCache: { jwks: JwksDocument; fetchedAtMs: number } | null = null;
  let projectSnapshotCache: CachedSnapshot | null = null;
  const tenantSnapshotCache = new Map<string, CachedSnapshot>();
  const inflightRefreshes = new Map<string, Promise<void>>();
  const auditQueue: AuditEventPayload[] = [];

  async function requestJson<T>(
    method: string,
    path: string,
    init?: {
      body?: unknown;
      headers?: Record<string, string>;
      allowNotModified?: boolean;
    },
  ): Promise<{ status: number; data: T | null; etag?: string }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const headers: Record<string, string> = {
        Authorization: `Bearer ${options.apiKey}`,
        Accept: "application/json",
        ...init?.headers,
      };
      let bodyStr: string | undefined;
      if (init?.body !== undefined) {
        headers["Content-Type"] = "application/json";
        bodyStr = JSON.stringify(init.body);
      }

      const res = await fetchImpl(`${baseUrl}${path}`, {
        method,
        headers,
        ...(bodyStr !== undefined ? { body: bodyStr } : {}),
        signal: controller.signal,
      });

      const etag = res.headers.get("etag") ?? undefined;
      if (init?.allowNotModified && res.status === 304) {
        return { status: 304, data: null, etag };
      }

      if (!res.ok) {
        let errMessage = `Control plane returned HTTP ${res.status}`;
        let errCode: string | undefined;
        try {
          const errJson = (await res.json()) as { error?: { message?: string; code?: string } };
          if (errJson.error?.message) {
            errMessage = errJson.error.message;
          }
          if (errJson.error?.code) {
            errCode = errJson.error.code;
          }
        } catch {
          // ignore non-JSON error body
        }
        throw new LimitryApiError(res.status, errMessage, errCode);
      }

      if (res.status === 204) {
        return { status: 204, data: null, etag };
      }

      const data = (await res.json()) as T;
      return { status: res.status, data, etag };
    } finally {
      clearTimeout(timer);
    }
  }

  async function refreshJwks(): Promise<JwksDocument> {
    const { data } = await requestJson<JwksDocument>("GET", "/v1/jwks");
    if (!data || !Array.isArray(data.keys)) {
      throw new Error("Invalid JWKS response from control plane");
    }
    jwksCache = { jwks: data, fetchedAtMs: Date.now() };
    return data;
  }

  async function getJwks(forceRefresh = false): Promise<JwksDocument> {
    if (!forceRefresh && jwksCache && Date.now() - jwksCache.fetchedAtMs <= maxStaleMs) {
      return jwksCache.jwks;
    }
    return refreshJwks();
  }

  function setTenantCacheEntry(tenantId: string, entry: CachedSnapshot): void {
    // Maintain LRU insertion order
    if (tenantSnapshotCache.has(tenantId)) {
      tenantSnapshotCache.delete(tenantId);
    }
    tenantSnapshotCache.set(tenantId, entry);
    if (tenantSnapshotCache.size > maxTenants) {
      const oldestKey = tenantSnapshotCache.keys().next().value;
      if (oldestKey !== undefined) {
        tenantSnapshotCache.delete(oldestKey);
      }
    }
  }

  async function fetchAndVerifySnapshot(tenantId?: string): Promise<void> {
    const existing = tenantId ? tenantSnapshotCache.get(tenantId) : projectSnapshotCache;
    const query = tenantId ? `?tenantId=${encodeURIComponent(tenantId)}` : "";
    const headers: Record<string, string> = {};
    if (existing?.etag) {
      headers["If-None-Match"] = existing.etag;
    }

    const response = await requestJson<{ signedSnapshot: string | null }>(
      "GET",
      `/v1/policies/snapshot${query}`,
      { headers, allowNotModified: true },
    );

    if (response.status === 304 && existing) {
      const refreshed: CachedSnapshot = {
        ...existing,
        fetchedAtMs: Date.now(),
        etag: response.etag ?? existing.etag,
      };
      if (tenantId) {
        setTenantCacheEntry(tenantId, refreshed);
      } else {
        projectSnapshotCache = refreshed;
      }
      return;
    }

    const signedSnapshot = response.data?.signedSnapshot ?? null;
    if (signedSnapshot === null) {
      if (!tenantId) {
        throw new Error("Project default policy snapshot was null");
      }
      setTenantCacheEntry(tenantId, {
        policy: null,
        fetchedAtMs: Date.now(),
        etag: response.etag,
      });
      return;
    }

    let jwks = await getJwks(false);
    let verified = await verifyPolicySnapshot({
      token: signedSnapshot,
      jwks,
      expectedIssuer: options.expectedIssuer,
      expectedProjectId: options.expectedProjectId,
    });

    if (!verified.valid && verified.code === "unknown_kid") {
      jwks = await getJwks(true);
      verified = await verifyPolicySnapshot({
        token: signedSnapshot,
        jwks,
        expectedIssuer: options.expectedIssuer,
        expectedProjectId: options.expectedProjectId,
      });
    }

    if (!verified.valid) {
      throw new Error(`Policy snapshot signature verification failed: ${verified.code}`);
    }

    const entry: CachedSnapshot = {
      policy: verified.claims.policy,
      fetchedAtMs: Date.now(),
      etag: response.etag,
    };

    if (tenantId) {
      setTenantCacheEntry(tenantId, entry);
    } else {
      projectSnapshotCache = entry;
    }
  }

  function triggerBackgroundRefresh(cacheKey: string, tenantId?: string): void {
    if (inflightRefreshes.has(cacheKey)) {
      return;
    }
    const promise = fetchAndVerifySnapshot(tenantId)
      .catch((err) => {
        options.onTransportError?.(err, { operation: "policy_refresh", tenantId });
      })
      .finally(() => {
        inflightRefreshes.delete(cacheKey);
      });
    inflightRefreshes.set(cacheKey, promise);
  }

  async function resolvePolicies(tenantId: string): Promise<{
    projectPolicy: PolicyDocument;
    tenantPolicy: PolicyDocument | null;
    evaluatedLocally: boolean;
  }> {
    const now = Date.now();
    let evaluatedLocally = true;

    // 1. Project default policy
    const projectAge = projectSnapshotCache ? now - projectSnapshotCache.fetchedAtMs : Infinity;
    if (!projectSnapshotCache?.policy || projectAge > maxStaleMs) {
      evaluatedLocally = false;
      await fetchAndVerifySnapshot(undefined);
    } else if (projectAge > refreshIntervalMs) {
      triggerBackgroundRefresh("__project__", undefined);
    }

    // 2. Tenant override policy
    const cachedTenant = tenantSnapshotCache.get(tenantId);
    const tenantAge = cachedTenant ? now - cachedTenant.fetchedAtMs : Infinity;
    if (!cachedTenant || tenantAge > maxStaleMs) {
      evaluatedLocally = false;
      await fetchAndVerifySnapshot(tenantId);
    } else if (tenantAge > refreshIntervalMs) {
      triggerBackgroundRefresh(`tenant:${tenantId}`, tenantId);
    }

    const projectPolicy = projectSnapshotCache?.policy;
    if (!projectPolicy) {
      throw new Error("Project default policy unavailable");
    }
    const tenantPolicy = tenantSnapshotCache.get(tenantId)?.policy ?? null;
    return { projectPolicy, tenantPolicy, evaluatedLocally };
  }

  async function reserveCounter(
    plan: CounterCheckPlan,
    callerIdempotencyKey?: string,
  ): Promise<{ allowed: boolean; current: number; retryAfterSeconds?: number }> {
    const scopedIdempotencyKey = callerIdempotencyKey
      ? `${callerIdempotencyKey}:${plan.ruleId}`
      : undefined;
    const { data } = await requestJson<{
      allowed: boolean;
      current: number;
      retryAfterSeconds?: number;
    }>("POST", "/v1/counters/reserve", {
      body: {
        bucketKey: plan.bucketKey,
        limit: plan.max,
        windowSeconds: plan.windowSeconds,
        amount: plan.amount,
        ...(scopedIdempotencyKey ? { idempotencyKey: scopedIdempotencyKey } : {}),
      },
    });
    if (!data || typeof data.allowed !== "boolean") {
      throw new Error("Invalid counter reserve response");
    }
    return data;
  }

  async function consumeTokenNonce(jti: string, ttlSeconds: number): Promise<boolean> {
    if (options.nonceStore) {
      return options.nonceStore.consumeNonce(jti, ttlSeconds);
    }
    const { data } = await requestJson<{ consumed: boolean }>("POST", "/v1/tokens/consume", {
      body: { jti, ttlSeconds },
    });
    if (!data || typeof data.consumed !== "boolean") {
      throw new Error("Invalid token consume response");
    }
    return data.consumed;
  }

  async function createApprovalRequest(payload: {
    tenantId: string;
    action: string;
    riskTags: ReadonlyArray<RiskTag>;
    params: Record<string, unknown>;
    paramsHash: string;
    summary: string;
    caller: CallerContext;
    environment: string;
    resourceScope?: string;
    matchedRuleId?: string;
    ttlSeconds?: number;
    idempotencyKey?: string;
  }): Promise<{ id: string; expiresAt: string }> {
    const { data } = await requestJson<{
      approval: { id: string; expiresAt: string };
    }>("POST", "/v1/approvals", { body: payload });
    if (!data?.approval?.id || !data.approval.expiresAt) {
      throw new Error("Invalid approval creation response");
    }
    return { id: data.approval.id, expiresAt: data.approval.expiresAt };
  }

  async function flushAuditQueue(): Promise<void> {
    if (auditQueue.length === 0) {
      return;
    }
    const batch = auditQueue.splice(0, auditQueue.length);
    try {
      await requestJson("POST", "/v1/audit/events", { body: { events: batch } });
    } catch (err) {
      options.onTransportError?.(err, { operation: "audit_flush" });
    }
  }

  function enqueueLocalAudit(event: AuditEventPayload): void {
    if (!auditLocalDecisions) {
      return;
    }
    auditQueue.push(event);
    if (auditQueue.length >= AUDIT_FLUSH_BATCH_SIZE) {
      void flushAuditQueue();
    }
  }

  function buildDegradedDecision(failMode: FailMode, startedAt: number): GuardDecision {
    const latencyMs = Math.max(0, nowMs() - startedAt);
    if (failMode === "open") {
      return {
        decision: "allow",
        reasonCode: "fail_open_fallback",
        meta: {
          evaluatedLocally: false,
          latencyMs,
          degraded: true,
        },
      };
    }
    return {
      decision: "deny",
      reasonCode: "guardrail_unavailable",
      message: "Unable to verify action policy right now. Please try again.",
      meta: {
        evaluatedLocally: false,
        latencyMs,
        degraded: true,
      },
    };
  }

  async function evaluate<TParams extends Record<string, unknown> = Record<string, unknown>>(
    input: EvaluateInput<TParams>,
  ): Promise<GuardDecision> {
    const startedAt = nowMs();
    const actionDef = typeof input.action === "string" ? undefined : input.action;
    const actionKey = typeof input.action === "string" ? input.action : input.action.action;
    const riskTags: ReadonlyArray<RiskTag> = actionDef?.riskTags ?? [];
    const failMode: FailMode = input.failMode ?? actionDef?.failMode ?? "closed";
    const environment = input.environment ?? defaultEnvironment;
    const params: Record<string, unknown> = input.params ?? {};

    let projectPolicy: PolicyDocument;
    let tenantPolicy: PolicyDocument | null;
    let evaluatedLocally: boolean;

    try {
      const resolved = await resolvePolicies(input.tenantId);
      projectPolicy = resolved.projectPolicy;
      tenantPolicy = resolved.tenantPolicy;
      evaluatedLocally = resolved.evaluatedLocally;
    } catch (err) {
      options.onTransportError?.(err, {
        operation: "resolve_policies",
        action: actionKey,
        tenantId: input.tenantId,
      });
      return buildDegradedDecision(failMode, startedAt);
    }

    const coreResult = evaluatePolicy(
      {
        action: { key: actionKey, riskTags },
        tenantId: input.tenantId,
        params,
        caller: input.caller,
        context: {
          environment,
          ...(input.resourceScope !== undefined ? { resourceScope: input.resourceScope } : {}),
        },
      },
      { projectPolicy, tenantPolicy },
    );

    // 1. Policy deny ALWAYS wins (even if approvalToken is present; never consume jti).
    if (coreResult.decision === "deny") {
      const latencyMs = Math.max(0, nowMs() - startedAt);
      enqueueLocalAudit({
        tenantId: input.tenantId,
        action: actionKey,
        decision: "deny",
        reasonCode: coreResult.reasonCode,
        matchedRuleId: coreResult.matchedRuleId,
        callerId: input.caller.id,
        callerType: input.caller.type,
        environment,
        evaluatedLocally,
        timestamp: new Date().toISOString(),
      });
      return {
        decision: "deny",
        reasonCode: coreResult.reasonCode,
        message: "This action is not permitted by the current policy.",
        ...(coreResult.matchedRuleId !== undefined
          ? { matchedRuleId: coreResult.matchedRuleId }
          : {}),
        policyVersion: coreResult.policyVersion,
        meta: { evaluatedLocally, latencyMs },
      };
    }

    const denyCounters = coreResult.counterChecks.filter((c) => c.onExceed === "deny");
    const approvalCounters = coreResult.counterChecks.filter(
      (c) => c.onExceed === "require_approval",
    );

    // 2. Approval token retry path
    if (input.approvalToken) {
      let jwks: JwksDocument;
      try {
        jwks = await getJwks(false);
      } catch (err) {
        options.onTransportError?.(err, {
          operation: "get_jwks",
          action: actionKey,
          tenantId: input.tenantId,
        });
        return buildDegradedDecision(failMode, startedAt);
      }

      let verified = await verifyApprovalToken({
        token: input.approvalToken,
        jwks,
        expectedTenantId: input.tenantId,
        expectedAction: actionKey,
        params,
        expectedProjectId: options.expectedProjectId ?? projectPolicy.projectId,
        expectedIssuer: options.expectedIssuer,
        expectedCallerId: input.caller.id,
      });

      if (!verified.valid && verified.code === "unknown_kid") {
        try {
          jwks = await getJwks(true);
          evaluatedLocally = false;
          verified = await verifyApprovalToken({
            token: input.approvalToken,
            jwks,
            expectedTenantId: input.tenantId,
            expectedAction: actionKey,
            params,
            expectedProjectId: options.expectedProjectId ?? projectPolicy.projectId,
            expectedIssuer: options.expectedIssuer,
            expectedCallerId: input.caller.id,
          });
        } catch (err) {
          options.onTransportError?.(err, {
            operation: "refresh_jwks",
            action: actionKey,
            tenantId: input.tenantId,
          });
          return buildDegradedDecision(failMode, startedAt);
        }
      }

      // Security invariant: invalid/expired/tampered token ALWAYS denies regardless of failMode
      if (!verified.valid) {
        const reasonCode =
          verified.code === "params_mismatch"
            ? "params_mismatch"
            : verified.code === "expired"
              ? "approval_token_expired"
              : "approval_token_invalid";
        return {
          decision: "deny",
          reasonCode,
          message: verified.message,
          ...(coreResult.matchedRuleId !== undefined
            ? { matchedRuleId: coreResult.matchedRuleId }
            : {}),
          policyVersion: coreResult.policyVersion,
          meta: { evaluatedLocally, latencyMs: Math.max(0, nowMs() - startedAt) },
        };
      }

      // Consume single-use jti FIRST before reserving denyCounters so a replayed token
      // cannot burn rate-limit budget.
      const needsApprovalGate =
        coreResult.decision === "require_approval" || approvalCounters.length > 0;
      if (needsApprovalGate) {
        const remainingTtl = Math.max(1, verified.claims.exp - Math.floor(Date.now() / 1000));
        let consumed: boolean;
        try {
          if (!options.nonceStore) {
            evaluatedLocally = false;
          }
          consumed = await consumeTokenNonce(verified.claims.jti, remainingTtl);
        } catch (err) {
          options.onTransportError?.(err, {
            operation: "consume_nonce",
            action: actionKey,
            tenantId: input.tenantId,
          });
          return buildDegradedDecision(failMode, startedAt);
        }

        // Security invariant: replayed jti ALWAYS denies regardless of failMode
        if (!consumed) {
          return {
            decision: "deny",
            reasonCode: "approval_token_replayed",
            message: "This approval token has already been used.",
            ...(coreResult.matchedRuleId !== undefined
              ? { matchedRuleId: coreResult.matchedRuleId }
              : {}),
            policyVersion: coreResult.policyVersion,
            meta: { evaluatedLocally, latencyMs: Math.max(0, nowMs() - startedAt) },
          };
        }
      }

      // Hard onExceed: "deny" counters still cannot be bypassed by an approval token
      let reservedCounter:
        | { ruleId: string; current: number; max: number; windowSeconds: number }
        | undefined;
      for (const plan of denyCounters) {
        evaluatedLocally = false;
        let res: { allowed: boolean; current: number; retryAfterSeconds?: number };
        try {
          res = await reserveCounter(plan, input.idempotencyKey);
        } catch (err) {
          options.onTransportError?.(err, {
            operation: "counter_reserve",
            action: actionKey,
            tenantId: input.tenantId,
          });
          return buildDegradedDecision(failMode, startedAt);
        }
        if (!res.allowed) {
          return {
            decision: "deny",
            reasonCode: "rate_limit_exceeded",
            message: "Action limit exceeded for the current window.",
            matchedRuleId: plan.ruleId,
            policyVersion: coreResult.policyVersion,
            counter: {
              ruleId: plan.ruleId,
              current: res.current,
              max: plan.max,
              windowSeconds: plan.windowSeconds,
              ...(res.retryAfterSeconds !== undefined
                ? { retryAfterSeconds: res.retryAfterSeconds }
                : {}),
            },
            meta: { evaluatedLocally: false, latencyMs: Math.max(0, nowMs() - startedAt) },
          };
        }
        reservedCounter = {
          ruleId: plan.ruleId,
          current: res.current,
          max: plan.max,
          windowSeconds: plan.windowSeconds,
        };
      }

      if (needsApprovalGate) {
        return {
          decision: "allow",
          reasonCode: "approval_verified",
          ...(coreResult.matchedRuleId !== undefined
            ? { matchedRuleId: coreResult.matchedRuleId }
            : {}),
          policyVersion: coreResult.policyVersion,
          approval: {
            approvalId: verified.claims.approval_id,
            approverRef: verified.claims.approver_ref,
            jti: verified.claims.jti,
          },
          ...(reservedCounter ? { counter: reservedCounter } : {}),
          meta: { evaluatedLocally, latencyMs: Math.max(0, nowMs() - startedAt) },
        };
      }

      // Policy is already allow with no approval counters
      return {
        decision: "allow",
        reasonCode: coreResult.reasonCode,
        ...(coreResult.matchedRuleId !== undefined
          ? { matchedRuleId: coreResult.matchedRuleId }
          : {}),
        policyVersion: coreResult.policyVersion,
        ...(reservedCounter ? { counter: reservedCounter } : {}),
        meta: { evaluatedLocally, latencyMs: Math.max(0, nowMs() - startedAt) },
      };
    }

    const requestApproval = async (
      reasonCode: string,
      matchedRuleId?: string,
    ): Promise<GuardDecision> => {
      const paramsHash = await computeParamsHash(actionKey, params);
      const redacted = redactParams(params, actionDef?.redactPaths);
      const summary =
        input.summary ??
        (actionDef?.summary ? actionDef.summary(params as TParams) : `Execute action ${actionKey}`);
      try {
        const created = await createApprovalRequest({
          tenantId: input.tenantId,
          action: actionKey,
          riskTags,
          params: redacted,
          paramsHash,
          summary,
          caller: input.caller,
          environment,
          ...(input.resourceScope !== undefined ? { resourceScope: input.resourceScope } : {}),
          ...(matchedRuleId !== undefined ? { matchedRuleId } : {}),
          ...(coreResult.approvalTtlSeconds !== undefined
            ? { ttlSeconds: coreResult.approvalTtlSeconds }
            : {}),
          ...(input.idempotencyKey !== undefined ? { idempotencyKey: input.idempotencyKey } : {}),
        });
        return {
          decision: "require_approval",
          reasonCode,
          message: "This action requires approval before it can be executed.",
          ...(matchedRuleId !== undefined ? { matchedRuleId } : {}),
          policyVersion: coreResult.policyVersion,
          approval: {
            id: created.id,
            status: "pending",
            action: actionKey,
            paramsHash,
            summary,
            expiresAt: created.expiresAt,
          },
          meta: { evaluatedLocally: false, latencyMs: Math.max(0, nowMs() - startedAt) },
        };
      } catch (err) {
        options.onTransportError?.(err, {
          operation: "create_approval",
          action: actionKey,
          tenantId: input.tenantId,
        });
        return buildDegradedDecision(failMode, startedAt);
      }
    };

    // 3. Static require_approval (no approvalToken): return require_approval BEFORE reserving
    // denyCounters so the action is not double-counted when retried with an approvalToken.
    if (coreResult.decision === "require_approval") {
      return requestApproval(coreResult.reasonCode, coreResult.matchedRuleId);
    }

    // 4. No approvalToken & not static require_approval: enforce denyCounters first
    let lastReservedCounter:
      | { ruleId: string; current: number; max: number; windowSeconds: number }
      | undefined;

    for (const plan of denyCounters) {
      evaluatedLocally = false;
      let res: { allowed: boolean; current: number; retryAfterSeconds?: number };
      try {
        res = await reserveCounter(plan, input.idempotencyKey);
      } catch (err) {
        options.onTransportError?.(err, {
          operation: "counter_reserve",
          action: actionKey,
          tenantId: input.tenantId,
        });
        return buildDegradedDecision(failMode, startedAt);
      }
      if (!res.allowed) {
        return {
          decision: "deny",
          reasonCode: "rate_limit_exceeded",
          message: "Action limit exceeded for the current window.",
          matchedRuleId: plan.ruleId,
          policyVersion: coreResult.policyVersion,
          counter: {
            ruleId: plan.ruleId,
            current: res.current,
            max: plan.max,
            windowSeconds: plan.windowSeconds,
            ...(res.retryAfterSeconds !== undefined
              ? { retryAfterSeconds: res.retryAfterSeconds }
              : {}),
          },
          meta: { evaluatedLocally: false, latencyMs: Math.max(0, nowMs() - startedAt) },
        };
      }
      lastReservedCounter = {
        ruleId: plan.ruleId,
        current: res.current,
        max: plan.max,
        windowSeconds: plan.windowSeconds,
      };
    }

    // 5. Counters with onExceed: "require_approval"
    for (const plan of approvalCounters) {
      evaluatedLocally = false;
      let res: { allowed: boolean; current: number; retryAfterSeconds?: number };
      try {
        res = await reserveCounter(plan, input.idempotencyKey);
      } catch (err) {
        options.onTransportError?.(err, {
          operation: "counter_reserve",
          action: actionKey,
          tenantId: input.tenantId,
        });
        return buildDegradedDecision(failMode, startedAt);
      }
      if (!res.allowed) {
        return requestApproval("rate_limit_approval_required", plan.ruleId);
      }
      lastReservedCounter = {
        ruleId: plan.ruleId,
        current: res.current,
        max: plan.max,
        windowSeconds: plan.windowSeconds,
      };
    }

    // 6. Allowed
    const latencyMs = Math.max(0, nowMs() - startedAt);
    enqueueLocalAudit({
      tenantId: input.tenantId,
      action: actionKey,
      decision: "allow",
      reasonCode: coreResult.reasonCode,
      matchedRuleId: coreResult.matchedRuleId,
      callerId: input.caller.id,
      callerType: input.caller.type,
      environment,
      evaluatedLocally,
      timestamp: new Date().toISOString(),
    });

    return {
      decision: "allow",
      reasonCode: coreResult.reasonCode,
      ...(coreResult.matchedRuleId !== undefined
        ? { matchedRuleId: coreResult.matchedRuleId }
        : {}),
      policyVersion: coreResult.policyVersion,
      ...(lastReservedCounter ? { counter: lastReservedCounter } : {}),
      meta: { evaluatedLocally, latencyMs },
    };
  }

  const approvals: ApprovalsClient = {
    async list(query) {
      const search = new URLSearchParams({ tenantId: query.tenantId });
      if (query.status) search.set("status", query.status);
      if (query.action) search.set("action", query.action);
      if (query.limit !== undefined) search.set("limit", String(query.limit));
      if (query.cursor) search.set("cursor", query.cursor);
      const { data } = await requestJson<{
        items: ReadonlyArray<ApprovalRecord>;
        nextCursor?: string;
      }>("GET", `/v1/approvals?${search.toString()}`);
      return data ?? { items: [] };
    },

    async get(approvalId, opts) {
      const search = new URLSearchParams({ tenantId: opts.tenantId });
      const { data } = await requestJson<{ approval: ApprovalRecord }>(
        "GET",
        `/v1/approvals/${encodeURIComponent(approvalId)}?${search.toString()}`,
      );
      if (!data?.approval) {
        throw new Error("Approval record missing from response");
      }
      return data.approval;
    },

    async approve(approvalId, input) {
      const { data } = await requestJson<{
        approval: ApprovalRecord;
        approvalToken: string;
        expiresAt: string;
      }>("POST", `/v1/approvals/${encodeURIComponent(approvalId)}/approve`, {
        body: input,
      });
      if (!data?.approval || !data.approvalToken) {
        throw new Error("Approval token missing from approve response");
      }
      return data;
    },

    async deny(approvalId, input) {
      const { data } = await requestJson<{ approval: ApprovalRecord }>(
        "POST",
        `/v1/approvals/${encodeURIComponent(approvalId)}/deny`,
        { body: input },
      );
      if (!data?.approval) {
        throw new Error("Approval record missing from deny response");
      }
      return data;
    },
  };

  const tenantPolicies: TenantPoliciesClient = {
    async get(tenantId) {
      const { data } = await requestJson<{
        policy: PolicyDocument | null;
        effectivePolicy: PolicyDocument;
        projectDefaultVersion: number;
      }>("GET", `/v1/tenants/${encodeURIComponent(tenantId)}/policy`);
      if (!data?.effectivePolicy) {
        throw new Error("Tenant policy missing from response");
      }
      return data;
    },

    async upsert(tenantId, input) {
      const { data } = await requestJson<{ policy: PolicyDocument }>(
        "PUT",
        `/v1/tenants/${encodeURIComponent(tenantId)}/policy`,
        { body: input },
      );
      if (!data?.policy) {
        throw new Error("Upserted tenant policy missing from response");
      }
      setTenantCacheEntry(tenantId, {
        policy: data.policy,
        fetchedAtMs: Date.now(),
      });
      return data;
    },

    async reset(tenantId) {
      const { data } = await requestJson<{ reset: true }>(
        "DELETE",
        `/v1/tenants/${encodeURIComponent(tenantId)}/policy`,
      );
      setTenantCacheEntry(tenantId, {
        policy: null,
        fetchedAtMs: Date.now(),
      });
      return data ?? { reset: true };
    },

    async simulate(tenantId, input) {
      const { projectPolicy, tenantPolicy } = await resolvePolicies(tenantId);
      const effectiveTenantPolicy: PolicyDocument | null = input.candidateRules
        ? {
            schemaVersion: 1,
            projectId: projectPolicy.projectId,
            tenantId,
            version: (tenantPolicy?.version ?? 0) + 1,
            defaultEffect: tenantPolicy?.defaultEffect ?? projectPolicy.defaultEffect,
            rules: input.candidateRules,
            issuedAt: new Date().toISOString(),
          }
        : tenantPolicy;

      return evaluatePolicy(
        {
          action: { key: input.action, riskTags: input.riskTags ?? [] },
          tenantId,
          params: input.params ?? {},
          caller: input.caller,
          context: { environment: input.environment ?? defaultEnvironment },
        },
        { projectPolicy, tenantPolicy: effectiveTenantPolicy },
      );
    },
  };

  return {
    evaluate,
    async sync(syncOptions) {
      await getJwks(true);
      await fetchAndVerifySnapshot(undefined);
      if (syncOptions?.tenantId) {
        await fetchAndVerifySnapshot(syncOptions.tenantId);
      }
    },
    flush: flushAuditQueue,
    async close() {
      await flushAuditQueue();
      tenantSnapshotCache.clear();
      projectSnapshotCache = null;
      jwksCache = null;
    },
    approvals,
    tenantPolicies,
  };
}
