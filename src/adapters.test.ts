import { describe, expect, it } from "vitest";
import { limitryGuard as expressGuard } from "./adapters/express.ts";
import { limitryGuard as fastifyGuard } from "./adapters/fastify.ts";
import { limitryGuard as honoGuard } from "./adapters/hono.ts";
import { createMcpGuard, wrapMcpTool } from "./adapters/mcp.ts";
import {
  computeParamsHash,
  constructWebhookEvent,
  createLimitry,
  defineAction,
  generateEd25519KeyPair,
  guardRequest,
  type PolicyDocument,
  signApprovalToken,
  signPolicySnapshot,
  signWebhookPayload,
  verifyWebhookSignature,
  WebhookVerificationError,
} from "./index.ts";

async function createTestSdk() {
  const { publicJwk, privateJwk } = await generateEd25519KeyPair("k_adapter_1");
  const spent = new Set<string>();
  let approvalCount = 0;

  const projectPolicy: PolicyDocument = {
    schemaVersion: 1,
    projectId: "proj_adapters",
    tenantId: null,
    version: 1,
    defaultEffect: "allow",
    issuedAt: "2026-12-21T00:00:00.000Z",
    rules: [
      {
        id: "r_delete_db",
        match: { actions: ["delete_database"] },
        effect: "require_approval",
        reasonCode: "destructive_action",
      },
      {
        id: "r_rate_limited",
        match: { actions: ["send_broadcast_email"] },
        effect: "allow",
        counter: {
          id: "burst",
          max: 0,
          windowSeconds: 60,
          onExceed: "deny",
        },
        reasonCode: "burst_limit",
      },
    ],
  };

  const mockFetch: typeof globalThis.fetch = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : input.toString());
    if (url.pathname === "/v1/jwks") {
      return new Response(JSON.stringify({ keys: [publicJwk] }), { status: 200 });
    }
    if (url.pathname === "/v1/policies/snapshot") {
      if (url.searchParams.get("tenantId")) {
        return new Response(JSON.stringify({ signedSnapshot: null }), { status: 200 });
      }
      const signedSnapshot = await signPolicySnapshot({
        privateJwk,
        iss: "proj_adapters",
        aud: "proj_adapters",
        policy: projectPolicy,
      });
      return new Response(JSON.stringify({ signedSnapshot }), { status: 200 });
    }
    if (url.pathname === "/v1/counters/reserve") {
      return new Response(JSON.stringify({ allowed: false, current: 0, retryAfterSeconds: 60 }), {
        status: 200,
      });
    }
    if (url.pathname === "/v1/approvals") {
      approvalCount += 1;
      return new Response(
        JSON.stringify({
          approval: {
            id: `apr_adapter_${approvalCount}`,
            expiresAt: "2026-12-21T16:30:00.000Z",
          },
        }),
        { status: 201 },
      );
    }
    if (url.pathname === "/v1/tokens/consume") {
      const body = JSON.parse(String(init?.body)) as { jti: string };
      if (spent.has(body.jti)) {
        return new Response(JSON.stringify({ consumed: false }), { status: 200 });
      }
      spent.add(body.jti);
      return new Response(JSON.stringify({ consumed: true }), { status: 200 });
    }
    return new Response(null, { status: 404 });
  };

  const client = createLimitry({
    apiKey: "lmt_test",
    baseUrl: "https://control.example",
    fetch: mockFetch,
  });

  async function mintToken(action: string, params: Record<string, unknown>, jti: string) {
    const paramsHash = await computeParamsHash(action, params);
    return signApprovalToken({
      privateJwk,
      claims: {
        iss: "proj_adapters",
        aud: "proj_adapters",
        jti,
        approval_id: "apr_adapter_1",
        tenant_id: "ten_1",
        action,
        params_hash: paramsHash,
        caller_id: "agent_1",
        approver_ref: "usr_1",
        ttlSeconds: 300,
      },
    });
  }

  return { client, mintToken };
}

describe("Webhook HMAC-SHA256 signing & verification", () => {
  const sampleEvent = {
    id: "evt_01JXYZ",
    apiVersion: "2026-01" as const,
    type: "approval.requested" as const,
    createdAt: "2026-12-21T16:00:00.000Z",
    projectId: "proj_1",
    tenantId: "ten_1",
    data: {
      approval: {
        id: "apr_1",
        tenantId: "ten_1",
        action: "delete_database",
        riskTags: ["destructive"],
        status: "pending",
        summary: "Delete database db_prod_1",
        params: { databaseId: "db_prod_1" },
        paramsHash: "sha256:abc",
        caller: { id: "agent_1", type: "agent" },
        environment: "production",
        createdAt: "2026-12-21T16:00:00.000Z",
        expiresAt: "2026-12-21T16:05:00.000Z",
      },
    },
  };

  it("verifies valid signed webhooks and supports secret rotation", async () => {
    const rawBody = JSON.stringify(sampleEvent);
    const ts = 1797880000;
    const oldSig = await signWebhookPayload({ rawBody, timestamp: ts, secret: "whsec_old" });
    const newSig = await signWebhookPayload({ rawBody, timestamp: ts, secret: "whsec_new" });

    const event = await constructWebhookEvent({
      rawBody,
      headers: {
        "X-Limitry-Signature": `${oldSig} ${newSig}`,
        "X-Limitry-Timestamp": String(ts),
      },
      secret: ["whsec_current", "whsec_new"],
      nowSeconds: ts + 10,
    });

    expect(event.type).toBe("approval.requested");
    expect(event.id).toBe("evt_01JXYZ");
  });

  it("rejects tampered bodies and stale replay timestamps", async () => {
    const rawBody = JSON.stringify(sampleEvent);
    const ts = 1797880000;
    const sig = await signWebhookPayload({ rawBody, timestamp: ts, secret: "whsec_1" });

    const stale = await verifyWebhookSignature({
      rawBody,
      headers: new Headers({
        "x-limitry-signature": sig,
        "x-limitry-timestamp": String(ts),
      }),
      secret: "whsec_1",
      nowSeconds: ts + 600,
    });
    expect(stale.valid).toBe(false);
    if (!stale.valid) {
      expect(stale.code).toBe("timestamp_out_of_tolerance");
    }

    await expect(
      constructWebhookEvent({
        rawBody: `${rawBody} `,
        headers: {
          "x-limitry-signature": sig,
          "x-limitry-timestamp": String(ts),
        },
        secret: "whsec_1",
        nowSeconds: ts + 5,
      }),
    ).rejects.toThrow(WebhookVerificationError);
  });
});

describe("HTTP adapters (Fetch guardRequest, Hono, Express, Fastify)", () => {
  it("guardRequest clones Fetch Request body so downstream handler can still read it", async () => {
    const { client, mintToken } = await createTestSdk();
    const bodyObj = { databaseId: "db_prod_1" };
    const req1 = new Request("https://api.host.example/databases/delete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(bodyObj),
    });

    const denied = await guardRequest(req1, {
      client,
      action: "delete_database",
      getTenantId: () => "ten_1",
      getCaller: () => ({ id: "agent_1", type: "agent" }),
    });
    expect(denied.allowed).toBe(false);
    // Original Request stream was NOT consumed
    expect(req1.bodyUsed).toBe(false);
    expect(await req1.json()).toEqual(bodyObj);

    if (!denied.allowed) {
      expect(denied.response.status).toBe(403);
      const text = await denied.response.text();
      expect(text.toLowerCase()).not.toContain("limitry");
      expect(JSON.parse(text)).toMatchObject({
        error: {
          code: "approval_required",
          retry_header: "X-Approval-Token",
        },
      });
    }

    // Retry with X-Approval-Token
    const token = await mintToken("delete_database", bodyObj, "jti_fetch_1");
    const req2 = new Request("https://api.host.example/databases/delete", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Approval-Token": token,
      },
      body: JSON.stringify(bodyObj),
    });

    const allowed = await guardRequest(req2, {
      client,
      action: "delete_database",
      getTenantId: () => "ten_1",
      getCaller: () => ({ id: "agent_1", type: "agent" }),
    });
    expect(allowed.allowed).toBe(true);
    expect(req2.bodyUsed).toBe(false);
  });

  it("returns unbranded 429 with Retry-After on rate_limit_exceeded", async () => {
    const { client } = await createTestSdk();
    const req = new Request("https://api.host.example/broadcasts", { method: "POST" });
    const res = await guardRequest(req, {
      client,
      action: "send_broadcast_email",
      getTenantId: () => "ten_1",
      getCaller: () => ({ id: "agent_1", type: "agent" }),
      params: { subject: "Hello" },
    });
    expect(res.allowed).toBe(false);
    if (!res.allowed) {
      expect(res.response.status).toBe(429);
      expect(res.response.headers.get("Retry-After")).toBe("60");
      expect((await res.response.text()).toLowerCase()).not.toContain("limitry");
    }
  });

  it("works across Hono, Express, and Fastify middleware adapters", async () => {
    const { client, mintToken } = await createTestSdk();

    // Hono
    const honoMw = honoGuard({
      client,
      action: "delete_database",
      getTenantId: () => "ten_1",
      getCaller: () => ({ id: "agent_1", type: "agent" }),
      getParams: () => ({ databaseId: "db_1" }),
    });
    let honoNextCalled = false;
    const honoRes = await honoMw(
      {
        req: {
          header: () => undefined,
          json: async <T = unknown>() => ({ databaseId: "db_1" }) as T,
        },
        json: (data, status, headers) => new Response(JSON.stringify(data), { status, headers }),
      },
      async () => {
        honoNextCalled = true;
      },
    );
    expect(honoNextCalled).toBe(false);
    expect(honoRes?.status).toBe(403);

    // Express with approval token
    const expToken = await mintToken("delete_database", { databaseId: "db_1" }, "jti_exp_1");
    const expMw = expressGuard({
      client,
      action: "delete_database",
      getTenantId: () => "ten_1",
      getCaller: () => ({ id: "agent_1", type: "agent" }),
    });
    await new Promise<void>((resolve, reject) => {
      const req = {
        headers: { "x-approval-token": expToken },
        body: { databaseId: "db_1" },
      };
      const res = {
        status: () => res,
        setHeader: () => undefined,
        json: () => reject(new Error("Should have called next()")),
      };
      expMw(req, res, (err) => {
        if (err) reject(err);
        else resolve();
      });
    });

    // Fastify
    const fastMw = fastifyGuard({
      client,
      action: "delete_database",
      getTenantId: () => "ten_1",
      getCaller: () => ({ id: "agent_1", type: "agent" }),
    });
    let fastifyStatus = 0;
    let fastifyBody: unknown;
    await fastMw(
      { headers: {}, body: { databaseId: "db_1" } },
      {
        code(code) {
          fastifyStatus = code;
          return this;
        },
        header() {
          return this;
        },
        send(payload) {
          fastifyBody = payload;
          return payload;
        },
      },
    );
    expect(fastifyStatus).toBe(403);
    expect(JSON.stringify(fastifyBody).toLowerCase()).not.toContain("limitry");
  });
});

describe("MCP tool wrapper (wrapMcpTool & createMcpGuard)", () => {
  it("strips approvalToken before params_hash and handler execution and stays 100% unbranded", async () => {
    const { client, mintToken } = await createTestSdk();
    const deleteDatabase = defineAction({
      action: "delete_database",
      riskTags: ["destructive", "production"],
    });

    const receivedArgs: Array<Record<string, unknown>> = [];
    const wrapped = wrapMcpTool(
      {
        client,
        action: deleteDatabase,
        getTenantId: () => "ten_1",
        getCaller: () => ({ id: "agent_1", type: "agent" }),
      },
      async (args) => {
        receivedArgs.push(args);
        return { content: [{ type: "text", text: `Deleted ${String(args.databaseId)}` }] };
      },
    );

    // 1. Initial call triggers approval_required
    const first = await wrapped({ databaseId: "db_prod_1" }, {});
    expect(first.isError).toBe(true);
    expect(JSON.stringify(first).toLowerCase()).not.toContain("limitry");
    expect(first.structuredContent).toMatchObject({
      status: "approval_required",
      retryParameter: "approvalToken",
    });
    expect(receivedArgs.length).toBe(0);

    // 2. Retry with valid token: approvalToken stripped from params_hash AND handler args
    const token = await mintToken("delete_database", { databaseId: "db_prod_1" }, "jti_mcp_1");
    const second = await wrapped({ databaseId: "db_prod_1", approvalToken: token }, {});
    expect(second.isError).toBeUndefined();
    expect(receivedArgs).toEqual([{ databaseId: "db_prod_1" }]);
    expect(receivedArgs[0]).toBeDefined();
    expect(Object.hasOwn(receivedArgs[0] ?? {}, "approvalToken")).toBe(false);

    // 3. Factory helper rejects tampered args on retry
    const guardTool = createMcpGuard({
      client,
      getTenantId: () => "ten_1",
      getCaller: () => ({ id: "agent_1", type: "agent" }),
    });
    const guarded = guardTool("delete_database", async () => ({
      content: [{ type: "text", text: "ok" }],
    }));
    const token2 = await mintToken("delete_database", { databaseId: "db_prod_1" }, "jti_mcp_2");
    const tampered = await guarded({ databaseId: "db_prod_2", approvalToken: token2 }, {});
    expect(tampered.isError).toBe(true);
    expect(tampered.structuredContent).toMatchObject({
      status: "denied",
      reason: "params_mismatch",
    });
  });
});
