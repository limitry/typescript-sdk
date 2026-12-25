import { describe, expect, it } from "vitest";
import {
  type ApprovalRecord,
  computeParamsHash,
  createLimitry,
  defineAction,
  type Ed25519PrivateJwk,
  type Ed25519PublicJwk,
  generateEd25519KeyPair,
  type PolicyDocument,
  signApprovalToken,
  signPolicySnapshot,
} from "./index.ts";

interface MockControlPlaneState {
  projectPolicy: PolicyDocument;
  tenantPolicies: Map<string, PolicyDocument>;
  activeKey: { publicJwk: Ed25519PublicJwk; privateJwk: Ed25519PrivateJwk };
  allPublicKeys: Ed25519PublicJwk[];
  counters: Map<string, number>;
  counterIdempotency: Set<string>;
  spentNonces: Set<string>;
  approvals: Map<string, ApprovalRecord>;
  auditEvents: unknown[];
  fetchCalls: Array<{ method: string; path: string }>;
  failRoutes: Set<string>;
}

async function createMockControlPlane(projectPolicy: PolicyDocument) {
  const keyPair = await generateEd25519KeyPair("k_mock_1");
  const state: MockControlPlaneState = {
    projectPolicy,
    tenantPolicies: new Map(),
    activeKey: keyPair,
    allPublicKeys: [keyPair.publicJwk],
    counters: new Map(),
    counterIdempotency: new Set(),
    spentNonces: new Set(),
    approvals: new Map(),
    auditEvents: [],
    fetchCalls: [],
    failRoutes: new Set(),
  };

  let approvalSeq = 0;

  const mockFetch: typeof globalThis.fetch = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : input.toString());
    const method = init?.method ?? "GET";
    const path = `${url.pathname}${url.search}`;
    state.fetchCalls.push({ method, path });

    if (state.failRoutes.has("*") || state.failRoutes.has(url.pathname)) {
      return new Response(JSON.stringify({ error: { message: "Simulated outage" } }), {
        status: 503,
        headers: { "Content-Type": "application/json" },
      });
    }

    const jsonBody = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};

    if (method === "GET" && url.pathname === "/v1/jwks") {
      return new Response(JSON.stringify({ keys: state.allPublicKeys }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (method === "GET" && url.pathname === "/v1/policies/snapshot") {
      const tenantId = url.searchParams.get("tenantId");
      const policy = tenantId ? (state.tenantPolicies.get(tenantId) ?? null) : state.projectPolicy;
      const etag = policy ? `W/"v${policy.version}"` : `W/"none"`;
      if (init?.headers && (init.headers as Record<string, string>)["If-None-Match"] === etag) {
        return new Response(null, { status: 304, headers: { ETag: etag } });
      }
      if (!policy) {
        return new Response(JSON.stringify({ signedSnapshot: null }), {
          status: 200,
          headers: { "Content-Type": "application/json", ETag: etag },
        });
      }
      const signedSnapshot = await signPolicySnapshot({
        privateJwk: state.activeKey.privateJwk,
        iss: projectPolicy.projectId,
        aud: projectPolicy.projectId,
        policy,
      });
      return new Response(JSON.stringify({ signedSnapshot }), {
        status: 200,
        headers: { "Content-Type": "application/json", ETag: etag },
      });
    }

    if (method === "POST" && url.pathname === "/v1/counters/reserve") {
      const bucketKey = String(jsonBody.bucketKey);
      const limit = Number(jsonBody.limit);
      const amount = Number(jsonBody.amount);
      const idempotencyKey =
        typeof jsonBody.idempotencyKey === "string" ? jsonBody.idempotencyKey : undefined;

      const current = state.counters.get(bucketKey) ?? 0;
      if (idempotencyKey && state.counterIdempotency.has(idempotencyKey)) {
        return new Response(JSON.stringify({ allowed: true, current }), { status: 200 });
      }
      if (current + amount > limit) {
        return new Response(JSON.stringify({ allowed: false, current, retryAfterSeconds: 120 }), {
          status: 200,
        });
      }
      const next = current + amount;
      state.counters.set(bucketKey, next);
      if (idempotencyKey) {
        state.counterIdempotency.add(idempotencyKey);
      }
      return new Response(JSON.stringify({ allowed: true, current: next }), { status: 200 });
    }

    if (method === "POST" && url.pathname === "/v1/tokens/consume") {
      const jti = String(jsonBody.jti);
      if (state.spentNonces.has(jti)) {
        return new Response(JSON.stringify({ consumed: false }), { status: 200 });
      }
      state.spentNonces.add(jti);
      return new Response(JSON.stringify({ consumed: true }), { status: 200 });
    }

    if (method === "POST" && url.pathname === "/v1/approvals") {
      approvalSeq += 1;
      const id = `apr_${approvalSeq}`;
      const expiresAt = new Date(Date.now() + 300_000).toISOString();
      const record: ApprovalRecord = {
        id,
        tenantId: String(jsonBody.tenantId),
        action: String(jsonBody.action),
        riskTags: (jsonBody.riskTags as ApprovalRecord["riskTags"]) ?? [],
        status: "pending",
        summary: String(jsonBody.summary),
        params: (jsonBody.params as Record<string, unknown>) ?? {},
        paramsHash: String(jsonBody.paramsHash),
        caller: jsonBody.caller as ApprovalRecord["caller"],
        environment: String(jsonBody.environment),
        createdAt: new Date().toISOString(),
        expiresAt,
      };
      state.approvals.set(id, record);
      return new Response(JSON.stringify({ approval: record }), { status: 201 });
    }

    if (method === "GET" && url.pathname === "/v1/approvals") {
      const tenantId = url.searchParams.get("tenantId");
      const items = [...state.approvals.values()].filter((a) => a.tenantId === tenantId);
      return new Response(JSON.stringify({ items }), { status: 200 });
    }

    const approveMatch = url.pathname.match(/^\/v1\/approvals\/([^/]+)\/approve$/);
    if (method === "POST" && approveMatch?.[1]) {
      const id = decodeURIComponent(approveMatch[1]);
      const rec = state.approvals.get(id);
      if (!rec) return new Response(null, { status: 404 });
      const updated: ApprovalRecord = {
        ...rec,
        status: "approved",
        approverRef: String(jsonBody.approverRef),
        resolvedAt: new Date().toISOString(),
      };
      state.approvals.set(id, updated);
      const token = await signApprovalToken({
        privateJwk: state.activeKey.privateJwk,
        claims: {
          iss: projectPolicy.projectId,
          aud: projectPolicy.projectId,
          jti: `jti_${id}_${Date.now()}`,
          approval_id: id,
          tenant_id: rec.tenantId,
          action: rec.action,
          params_hash: rec.paramsHash,
          caller_id: rec.caller.id,
          approver_ref: String(jsonBody.approverRef),
          ttlSeconds: typeof jsonBody.ttlSeconds === "number" ? jsonBody.ttlSeconds : 300,
        },
      });
      return new Response(
        JSON.stringify({ approval: updated, approvalToken: token, expiresAt: updated.expiresAt }),
        { status: 200 },
      );
    }

    const denyMatch = url.pathname.match(/^\/v1\/approvals\/([^/]+)\/deny$/);
    if (method === "POST" && denyMatch?.[1]) {
      const id = decodeURIComponent(denyMatch[1]);
      const rec = state.approvals.get(id);
      if (!rec) return new Response(null, { status: 404 });
      const updated: ApprovalRecord = {
        ...rec,
        status: "denied",
        approverRef: String(jsonBody.approverRef),
        resolutionNote: typeof jsonBody.reason === "string" ? jsonBody.reason : undefined,
        resolvedAt: new Date().toISOString(),
      };
      state.approvals.set(id, updated);
      return new Response(JSON.stringify({ approval: updated }), { status: 200 });
    }

    const getApprovalMatch = url.pathname.match(/^\/v1\/approvals\/([^/]+)$/);
    if (method === "GET" && getApprovalMatch?.[1]) {
      const rec = state.approvals.get(decodeURIComponent(getApprovalMatch[1]));
      if (!rec) return new Response(null, { status: 404 });
      return new Response(JSON.stringify({ approval: rec }), { status: 200 });
    }

    const tenantPolicyMatch = url.pathname.match(/^\/v1\/tenants\/([^/]+)\/policy$/);
    if (tenantPolicyMatch?.[1]) {
      const tenantId = decodeURIComponent(tenantPolicyMatch[1]);
      if (method === "GET") {
        const policy = state.tenantPolicies.get(tenantId) ?? null;
        return new Response(
          JSON.stringify({
            policy,
            effectivePolicy: policy ?? state.projectPolicy,
            projectDefaultVersion: state.projectPolicy.version,
          }),
          { status: 200 },
        );
      }
      if (method === "PUT") {
        const prev = state.tenantPolicies.get(tenantId);
        const policy: PolicyDocument = {
          schemaVersion: 1,
          projectId: state.projectPolicy.projectId,
          tenantId,
          version: (prev?.version ?? 0) + 1,
          defaultEffect: (jsonBody.defaultEffect as PolicyDocument["defaultEffect"]) ?? "allow",
          rules: (jsonBody.rules as PolicyDocument["rules"]) ?? [],
          issuedAt: new Date().toISOString(),
        };
        state.tenantPolicies.set(tenantId, policy);
        return new Response(JSON.stringify({ policy }), { status: 200 });
      }
      if (method === "DELETE") {
        state.tenantPolicies.delete(tenantId);
        return new Response(JSON.stringify({ reset: true }), { status: 200 });
      }
    }

    if (method === "POST" && url.pathname === "/v1/audit/events") {
      const events = (jsonBody.events as unknown[]) ?? [];
      state.auditEvents.push(...events);
      return new Response(null, { status: 204 });
    }

    return new Response(null, { status: 404 });
  };

  return { state, mockFetch };
}

describe("@limitry/sdk runtime client", () => {
  const baseProjectPolicy: PolicyDocument = {
    schemaVersion: 1,
    projectId: "proj_acme",
    tenantId: null,
    version: 1,
    defaultEffect: "allow",
    issuedAt: "2026-12-21T00:00:00.000Z",
    rules: [
      {
        id: "r_provision_approval",
        match: { actions: ["provision_addon"], environments: ["production"] },
        when: { field: "params.monthlyCostCents", op: "gte", value: 5000 },
        effect: "require_approval",
        reasonCode: "spend_threshold_exceeded",
      },
      {
        id: "r_hard_deny",
        match: { actions: ["purge_all_backups"] },
        effect: "deny",
        reasonCode: "action_prohibited",
      },
      {
        id: "r_broadcast_velocity",
        match: { actions: ["send_broadcast_email"] },
        effect: "allow",
        counter: {
          id: "hourly_broadcasts",
          max: 1,
          windowSeconds: 3600,
          scope: "tenant",
          onExceed: "require_approval",
        },
        reasonCode: "broadcast_velocity_cap",
      },
      {
        id: "r_locked_hard_cap",
        locked: true,
        match: { actions: ["provision_addon"] },
        effect: "allow",
        counter: {
          id: "hard_addon_cap",
          max: 2,
          windowSeconds: 3600,
          scope: "tenant",
          onExceed: "deny",
        },
        reasonCode: "hard_addon_cap",
      },
    ],
  };

  it("evaluates cached allow/deny rules locally in <1ms with zero network hops and zero branding", async () => {
    const { state, mockFetch } = await createMockControlPlane(baseProjectPolicy);
    const client = createLimitry({
      apiKey: "lmt_test",
      baseUrl: "https://control.example",
      fetch: mockFetch,
    });

    await client.sync({ tenantId: "ten_1" });
    state.fetchCalls.length = 0;

    const allowed = await client.evaluate({
      action: "list_resources",
      tenantId: "ten_1",
      caller: { id: "agent_1", type: "agent" },
    });
    expect(allowed.decision).toBe("allow");
    expect(allowed.meta.evaluatedLocally).toBe(true);
    expect(state.fetchCalls.length).toBe(0);

    // Measure warm average local latency over 200 iterations to avoid single-call CI jitter
    const iterations = 200;
    let totalLatencyMs = 0;
    for (let i = 0; i < iterations; i += 1) {
      const res = await client.evaluate({
        action: "list_resources",
        tenantId: "ten_1",
        caller: { id: "agent_1", type: "agent" },
      });
      expect(res.meta.evaluatedLocally).toBe(true);
      totalLatencyMs += res.meta.latencyMs;
    }
    expect(totalLatencyMs / iterations).toBeLessThan(1);
    expect(state.fetchCalls.length).toBe(0);

    const denied = await client.evaluate({
      action: "purge_all_backups",
      tenantId: "ten_1",
      caller: { id: "agent_1", type: "agent" },
    });
    expect(denied.decision).toBe("deny");
    expect(denied.reasonCode).toBe("action_prohibited");
    expect(denied.meta.evaluatedLocally).toBe(true);
    expect(state.fetchCalls.length).toBe(0);

    // End-user transparency check: zero "limitry" strings anywhere in decisions
    expect(JSON.stringify(allowed).toLowerCase()).not.toContain("limitry");
    expect(JSON.stringify(denied).toLowerCase()).not.toContain("limitry");
  });

  it("enforces full approval loop, parameter tampering rejection, and single-use jti replay protection", async () => {
    const { state, mockFetch } = await createMockControlPlane(baseProjectPolicy);
    const client = createLimitry({
      apiKey: "lmt_test",
      baseUrl: "https://control.example",
      fetch: mockFetch,
    });

    const provisionAddon = defineAction({
      action: "provision_addon",
      riskTags: ["financial", "production"],
      redactPaths: ["internalSecret"],
      summary: (p: { addonId: string; monthlyCostCents: number }) =>
        `Provision ${p.addonId} ($${(p.monthlyCostCents / 100).toFixed(2)}/mo)`,
    });

    // 1. Trigger approval requirement
    const req = await client.evaluate({
      action: provisionAddon,
      tenantId: "ten_1",
      params: { addonId: "dedicated-ip", monthlyCostCents: 9900, internalSecret: "s3cr3t" },
      caller: { id: "agent_1", type: "agent" },
      idempotencyKey: "req_1",
    });

    expect(req.decision).toBe("require_approval");
    expect(JSON.stringify(req).toLowerCase()).not.toContain("limitry");
    // Edge case #1: static require_approval must NOT reserve locked denyCounters prematurely
    expect(state.counters.size).toBe(0);
    if (req.decision !== "require_approval") return;

    // Redaction verified on stored approval record
    const stored = await client.approvals.get(req.approval.id, { tenantId: "ten_1" });
    expect(stored.params.internalSecret).toBe("[REDACTED]");

    // 2. Host end-user approves via headless API
    const approved = await client.approvals.approve(req.approval.id, {
      tenantId: "ten_1",
      approverRef: "usr_owner_1",
    });
    expect(approved.approval.status).toBe("approved");

    // 3. Tampered params are rejected locally (even with failMode: "open") WITHOUT consuming jti
    const tampered = await client.evaluate({
      action: provisionAddon,
      tenantId: "ten_1",
      params: { addonId: "dedicated-ip", monthlyCostCents: 99900, internalSecret: "s3cr3t" },
      caller: { id: "agent_1", type: "agent" },
      approvalToken: approved.approvalToken,
      failMode: "open",
    });
    expect(tampered.decision).toBe("deny");
    expect(tampered.reasonCode).toBe("params_mismatch");
    expect(state.spentNonces.size).toBe(0);
    expect(state.counters.size).toBe(0);

    // 4. Legitimate retry succeeds, consumes jti atomically, and reserves locked denyCounter ONCE
    const retryOk = await client.evaluate({
      action: provisionAddon,
      tenantId: "ten_1",
      params: { addonId: "dedicated-ip", monthlyCostCents: 9900, internalSecret: "s3cr3t" },
      caller: { id: "agent_1", type: "agent" },
      approvalToken: approved.approvalToken,
      idempotencyKey: "req_1_retry",
    });
    expect(retryOk.decision).toBe("allow");
    expect(retryOk.reasonCode).toBe("approval_verified");
    if (retryOk.decision === "allow") {
      expect(retryOk.approval?.approverRef).toBe("usr_owner_1");
      expect(retryOk.counter?.current).toBe(1);
    }
    expect(state.spentNonces.size).toBe(1);
    const countersAfterFirstUse = new Map(state.counters);

    // 5. Replaying the exact same token is rejected BEFORE reserving denyCounters (no budget burn!)
    const replayed = await client.evaluate({
      action: provisionAddon,
      tenantId: "ten_1",
      params: { addonId: "dedicated-ip", monthlyCostCents: 9900, internalSecret: "s3cr3t" },
      caller: { id: "agent_1", type: "agent" },
      approvalToken: approved.approvalToken,
      idempotencyKey: "req_1_replay_new_key",
      failMode: "open",
    });
    expect(replayed.decision).toBe("deny");
    expect(replayed.reasonCode).toBe("approval_token_replayed");
    expect(state.counters).toEqual(countersAfterFirstUse);
  });

  it("enforces approvalToken retry precedence: policy deny wins & approval counters are not double-counted", async () => {
    const { state, mockFetch } = await createMockControlPlane(baseProjectPolicy);
    const client = createLimitry({
      apiKey: "lmt_test",
      baseUrl: "https://control.example",
      fetch: mockFetch,
    });

    // (a) Counter with onExceed: "require_approval" (max 1)
    const first = await client.evaluate({
      action: "send_broadcast_email",
      tenantId: "ten_2",
      params: { subject: "Launch #1" },
      caller: { id: "agent_1", type: "agent" },
      idempotencyKey: "bc_1",
    });
    expect(first.decision).toBe("allow");

    // Idempotent retry of call #1 does not double-count
    const firstRetry = await client.evaluate({
      action: "send_broadcast_email",
      tenantId: "ten_2",
      params: { subject: "Launch #1" },
      caller: { id: "agent_1", type: "agent" },
      idempotencyKey: "bc_1",
    });
    expect(firstRetry.decision).toBe("allow");

    // Call #2 exceeds max=1 -> require_approval
    const second = await client.evaluate({
      action: "send_broadcast_email",
      tenantId: "ten_2",
      params: { subject: "Launch #2" },
      caller: { id: "agent_1", type: "agent" },
      idempotencyKey: "bc_2",
    });
    expect(second.decision).toBe("require_approval");
    expect(second.reasonCode).toBe("rate_limit_approval_required");
    if (second.decision !== "require_approval") return;

    const approved = await client.approvals.approve(second.approval.id, {
      tenantId: "ten_2",
      approverRef: "usr_admin",
    });

    const counterBeforeRetry = new Map(state.counters);

    // Retry call #2 with approvalToken bypasses approval gate without double-counting counter
    const secondRetry = await client.evaluate({
      action: "send_broadcast_email",
      tenantId: "ten_2",
      params: { subject: "Launch #2" },
      caller: { id: "agent_1", type: "agent" },
      approvalToken: approved.approvalToken,
    });
    expect(secondRetry.decision).toBe("allow");
    expect(secondRetry.reasonCode).toBe("approval_verified");
    expect(state.counters).toEqual(counterBeforeRetry);

    // (b) If tenant policy changes to deny after approval was granted, deny STILL wins without consuming jti
    const paramsHash = await computeParamsHash("send_broadcast_email", { subject: "Blocked" });
    const freshToken = await signApprovalToken({
      privateJwk: state.activeKey.privateJwk,
      claims: {
        iss: "proj_acme",
        aud: "proj_acme",
        jti: "jti_never_spent",
        approval_id: "apr_blocked",
        tenant_id: "ten_2",
        action: "send_broadcast_email",
        params_hash: paramsHash,
        caller_id: "agent_1",
        approver_ref: "usr_admin",
        ttlSeconds: 300,
      },
    });

    await client.tenantPolicies.upsert("ten_2", {
      rules: [
        {
          id: "t_ban_broadcast",
          match: { actions: ["send_broadcast_email"] },
          effect: "deny",
          reasonCode: "broadcasts_disabled",
        },
      ],
    });

    const blockedRetry = await client.evaluate({
      action: "send_broadcast_email",
      tenantId: "ten_2",
      params: { subject: "Blocked" },
      caller: { id: "agent_1", type: "agent" },
      approvalToken: freshToken,
    });
    expect(blockedRetry.decision).toBe("deny");
    expect(blockedRetry.reasonCode).toBe("broadcasts_disabled");
    expect(state.spentNonces.has("jti_never_spent")).toBe(false);
  });

  it("enforces fail-closed vs fail-open behavior during control-plane outages", async () => {
    const { state, mockFetch } = await createMockControlPlane(baseProjectPolicy);
    const errors: string[] = [];
    const client = createLimitry({
      apiKey: "lmt_test",
      baseUrl: "https://control.example",
      fetch: mockFetch,
      onTransportError: (_err, ctx) => errors.push(ctx.operation),
    });

    state.failRoutes.add("*");

    const closed = await client.evaluate({
      action: "delete_database",
      tenantId: "ten_1",
      caller: { id: "agent_1", type: "agent" },
      failMode: "closed",
    });
    expect(closed.decision).toBe("deny");
    expect(closed.reasonCode).toBe("guardrail_unavailable");
    if (closed.decision === "deny") {
      expect(closed.meta.degraded).toBe(true);
    }

    const open = await client.evaluate({
      action: "delete_database",
      tenantId: "ten_1",
      caller: { id: "agent_1", type: "agent" },
      failMode: "open",
    });
    expect(open.decision).toBe("allow");
    expect(open.reasonCode).toBe("fail_open_fallback");
    if (open.decision === "allow") {
      expect(open.meta.degraded).toBe(true);
    }
    expect(errors.length).toBeGreaterThanOrEqual(2);
  });

  it("handles JWKS key rotation seamlessly and supports headless tenant policy simulation & reset", async () => {
    const { state, mockFetch } = await createMockControlPlane(baseProjectPolicy);
    const client = createLimitry({
      apiKey: "lmt_test",
      baseUrl: "https://control.example",
      fetch: mockFetch,
    });

    await client.sync({ tenantId: "ten_rot" });

    // Rotate signing key on control plane
    const rotated = await generateEd25519KeyPair("k_mock_2");
    state.activeKey = rotated;
    state.allPublicKeys.push(rotated.publicJwk);

    const paramsHash = await computeParamsHash("provision_addon", {
      addonId: "gpu",
      monthlyCostCents: 9900,
    });
    const tokenFromNewKey = await signApprovalToken({
      privateJwk: rotated.privateJwk,
      claims: {
        iss: "proj_acme",
        aud: "proj_acme",
        jti: "jti_rotated_1",
        approval_id: "apr_rot_1",
        tenant_id: "ten_rot",
        action: "provision_addon",
        params_hash: paramsHash,
        caller_id: "agent_1",
        approver_ref: "usr_1",
        ttlSeconds: 300,
      },
    });

    const verified = await client.evaluate({
      action: "provision_addon",
      tenantId: "ten_rot",
      params: { addonId: "gpu", monthlyCostCents: 9900 },
      caller: { id: "agent_1", type: "agent" },
      approvalToken: tokenFromNewKey,
    });
    expect(verified.decision).toBe("allow");
    expect(verified.reasonCode).toBe("approval_verified");

    // Simulate candidate tenant rule locally
    const sim = await client.tenantPolicies.simulate("ten_rot", {
      action: "send_broadcast_email",
      caller: { id: "agent_1", type: "agent" },
      candidateRules: [
        {
          id: "sim_deny",
          match: { actions: ["send_broadcast_email"] },
          effect: "deny",
          reasonCode: "sim_blocked",
        },
      ],
    });
    expect(sim.decision).toBe("deny");
    expect(sim.reasonCode).toBe("sim_blocked");

    // Reset tenant policy
    const resetRes = await client.tenantPolicies.reset("ten_rot");
    expect(resetRes.reset).toBe(true);
  });
});
