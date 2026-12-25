import { describe, expect, it } from "vitest";
import approvalVectors from "../../test-vectors/approval-tokens.json" with { type: "json" };
import canonicalVectors from "../../test-vectors/canonical-params.json" with { type: "json" };
import paramsHashVectors from "../../test-vectors/params-hash.json" with { type: "json" };
import policyEvalVectors from "../../test-vectors/policy-eval.json" with { type: "json" };
import {
  buildParamsHashPreimage,
  CanonicalizationError,
  canonicalizeParams,
  computeParamsHash,
  evaluatePolicy,
  generateEd25519KeyPair,
  type JwksDocument,
  type PolicyDocument,
  type PolicyEvaluationInput,
  redactParams,
  signApprovalToken,
  signPolicySnapshot,
  verifyApprovalToken,
  verifyPolicySnapshot,
} from "./core.ts";

describe("@limitry/sdk/core canonicalization & params_hash", () => {
  for (const tc of canonicalVectors.cases) {
    it(`canonical-params vector: ${tc.name}`, () => {
      expect(canonicalizeParams(tc.input)).toBe(tc.expected);
    });
  }

  for (const tc of paramsHashVectors.cases) {
    it(`params-hash vector: ${tc.name}`, async () => {
      expect(buildParamsHashPreimage(tc.action, tc.params)).toBe(tc.expectedPreimage);
      expect(await computeParamsHash(tc.action, tc.params)).toBe(tc.expectedHash);
    });
  }

  it("handles undefined, -0, and rejects non-finite numbers", () => {
    expect(canonicalizeParams({ b: undefined, a: -0, arr: [1, undefined, null] })).toBe(
      '{"a":0,"arr":[1,null,null]}',
    );
    expect(() => canonicalizeParams({ bad: Number.NaN })).toThrow(CanonicalizationError);
    expect(() => canonicalizeParams({ bad: Number.POSITIVE_INFINITY })).toThrow(
      CanonicalizationError,
    );
    expect(() => canonicalizeParams({ bad: Number.NEGATIVE_INFINITY })).toThrow(
      CanonicalizationError,
    );
  });

  it("redacts configured parameter paths without mutating input or altering params_hash", async () => {
    const params = {
      subject: "Quarterly Update",
      recipientCount: 400,
      credentials: { secretToken: "tok_super_secret" },
    };
    const hashBefore = await computeParamsHash("send_broadcast_email", params);
    const redacted = redactParams(params, ["credentials.secretToken", "__proto__.polluted"]);

    expect(redacted).toEqual({
      subject: "Quarterly Update",
      recipientCount: 400,
      credentials: { secretToken: "[REDACTED]" },
    });
    expect(params.credentials.secretToken).toBe("tok_super_secret");
    expect(await computeParamsHash("send_broadcast_email", params)).toBe(hashBefore);
  });
});

describe("@limitry/sdk/core policy evaluation", () => {
  for (const tc of policyEvalVectors.cases) {
    it(`policy-eval vector: ${tc.name}`, () => {
      const result = evaluatePolicy(tc.input as PolicyEvaluationInput, {
        projectPolicy: tc.projectPolicy as PolicyDocument,
        tenantPolicy: tc.tenantPolicy as PolicyDocument | null,
      });

      expect(result.decision).toBe(tc.expected.decision);
      expect(result.reasonCode).toBe(tc.expected.reasonCode);
      if ("matchedRuleId" in tc.expected && tc.expected.matchedRuleId !== undefined) {
        expect(result.matchedRuleId).toBe(tc.expected.matchedRuleId);
      }
      if ("approvalTtlSeconds" in tc.expected && tc.expected.approvalTtlSeconds !== undefined) {
        expect(result.approvalTtlSeconds).toBe(tc.expected.approvalTtlSeconds);
      }
      expect(result.counterChecks).toEqual(tc.expected.counterChecks);
    });
  }

  it("supports all condition operators, priority ordering, disabled rules, and prototype safety", () => {
    const policy: PolicyDocument = {
      schemaVersion: 1,
      projectId: "proj_ops",
      tenantId: null,
      version: 10,
      defaultEffect: "allow",
      issuedAt: "2026-12-21T00:00:00.000Z",
      rules: [
        {
          id: "disabled_rule",
          enabled: false,
          priority: 100,
          match: { actions: ["*"] },
          effect: "deny",
          reasonCode: "should_not_fire",
        },
        {
          id: "low_prio",
          priority: 1,
          match: { actions: ["provision_addon"] },
          effect: "allow",
          reasonCode: "low_prio_allow",
        },
        {
          id: "high_prio",
          priority: 50,
          match: { actions: ["provision_addon"] },
          when: {
            all: [
              { field: "params.name", op: "starts_with", value: "prod-" },
              { field: "params.name", op: "ends_with", value: "-cluster" },
              { field: "params.tier", op: "not_in", value: ["free", "starter"] },
              { field: "params.seats", op: "gt", value: 5 },
              { field: "params.seats", op: "lte", value: 100 },
              { field: "params.notes", op: "exists", value: true },
              { field: "params.region", op: "neq", value: "sandbox" },
              { field: "params.__proto__.polluted", op: "exists", value: false },
            ],
          },
          effect: "require_approval",
          reasonCode: "high_prio_approval",
          approvalTtlSeconds: 9999, // clamped to 600
        },
      ],
    };

    const result = evaluatePolicy(
      {
        action: { key: "provision_addon", riskTags: ["financial"] },
        tenantId: "ten_1",
        params: {
          name: "prod-analytics-cluster",
          tier: "enterprise",
          seats: 25,
          notes: "quarterly expansion",
          region: "us-east-1",
        },
        caller: { id: "agent_1", type: "agent" },
        context: { environment: "production" },
      },
      policy,
    );

    expect(result.decision).toBe("require_approval");
    expect(result.matchedRuleId).toBe("high_prio");
    expect(result.approvalTtlSeconds).toBe(600);
  });

  it("evaluates local policies strictly under 1ms on average", () => {
    const sample = policyEvalVectors.cases[1];
    expect(sample).toBeDefined();
    if (!sample) return;
    const policy = sample.projectPolicy as PolicyDocument;
    const input = sample.input as PolicyEvaluationInput;
    const iterations = 1000;

    // Warm up JIT
    for (let i = 0; i < 50; i += 1) {
      evaluatePolicy(input, policy);
    }

    const start = performance.now();
    for (let i = 0; i < iterations; i += 1) {
      evaluatePolicy(input, policy);
    }
    const avgMs = (performance.now() - start) / iterations;
    expect(avgMs).toBeLessThan(1);
  });
});

describe("@limitry/sdk/core Ed25519 approval tokens & signed policy snapshots", () => {
  for (const tc of approvalVectors.cases) {
    it(`approval-token vector: ${tc.name}`, async () => {
      const result = await verifyApprovalToken({
        token: tc.token,
        jwks: approvalVectors.jwks as JwksDocument,
        expectedProjectId: tc.expectedProjectId,
        expectedTenantId: tc.expectedTenantId,
        expectedAction: tc.expectedAction,
        expectedCallerId: "expectedCallerId" in tc ? tc.expectedCallerId : undefined,
        params: tc.params,
        nowSeconds: approvalVectors.nowSeconds,
      });

      expect(result.valid).toBe(tc.expectedValid);
      if (result.valid) {
        expect(result.claims.jti).toBe(tc.expectedJti);
      } else if ("expectedCode" in tc) {
        expect(result.code).toBe(tc.expectedCode);
      }
    });
  }

  it("enforces unbranded headers and TTL bounds (60..600s) on approval tokens", async () => {
    const { publicJwk, privateJwk } = await generateEd25519KeyPair("k_test_bounds");
    const paramsHash = await computeParamsHash("delete_database", { databaseId: "db_1" });

    await expect(
      signApprovalToken({
        privateJwk,
        claims: {
          iss: "proj_acme",
          aud: "proj_acme",
          jti: "jti_too_long",
          approval_id: "apr_1",
          tenant_id: "ten_1",
          action: "delete_database",
          params_hash: paramsHash,
          approver_ref: "usr_1",
          ttlSeconds: 3600,
        },
      }),
    ).rejects.toThrow("60 and 600");

    const token = await signApprovalToken({
      privateJwk,
      claims: {
        iss: "proj_acme",
        aud: "proj_acme",
        jti: "jti_ok",
        approval_id: "apr_1",
        tenant_id: "ten_1",
        action: "delete_database",
        params_hash: paramsHash,
        approver_ref: "usr_1",
        ttlSeconds: 300,
      },
    });

    // Decode header and payload to verify zero "limitry" branding
    const [h = "", p = ""] = token.split(".");
    const decodedHeader = atob(h.replaceAll("-", "+").replaceAll("_", "/"));
    const decodedPayload = atob(p.replaceAll("-", "+").replaceAll("_", "/"));
    expect(decodedHeader.toLowerCase()).not.toContain("limitry");
    expect(decodedPayload.toLowerCase()).not.toContain("limitry");

    const verified = await verifyApprovalToken({
      token,
      jwks: { keys: [publicJwk] },
      expectedProjectId: "proj_acme",
      expectedTenantId: "ten_1",
      expectedAction: "delete_database",
      params: { databaseId: "db_1" },
    });
    expect(verified.valid).toBe(true);

    // Direct verifyApprovalToken enforces expectedCallerId when token carries caller_id
    const callerBoundToken = await signApprovalToken({
      privateJwk,
      claims: {
        iss: "proj_acme",
        aud: "proj_acme",
        jti: "jti_caller_bound",
        approval_id: "apr_2",
        tenant_id: "ten_1",
        action: "delete_database",
        params_hash: paramsHash,
        caller_id: "agent_bound",
        approver_ref: "usr_1",
        ttlSeconds: 300,
      },
    });
    const missingCaller = await verifyApprovalToken({
      token: callerBoundToken,
      jwks: { keys: [publicJwk] },
      expectedProjectId: "proj_acme",
      expectedTenantId: "ten_1",
      expectedAction: "delete_database",
      params: { databaseId: "db_1" },
    });
    expect(missingCaller.valid).toBe(false);
    if (!missingCaller.valid) {
      expect(missingCaller.code).toBe("caller_mismatch");
    }
  });

  it("signs and verifies Ed25519 policy snapshots and rejects tampering", async () => {
    const { publicJwk, privateJwk } = await generateEd25519KeyPair("k_snap_1");
    const policy: PolicyDocument = {
      schemaVersion: 1,
      projectId: "proj_snap",
      tenantId: null,
      version: 3,
      defaultEffect: "allow",
      issuedAt: "2026-12-21T00:00:00.000Z",
      rules: [],
    };

    const signed = await signPolicySnapshot({
      privateJwk,
      iss: "proj_snap",
      aud: "proj_snap",
      policy,
    });

    const ok = await verifyPolicySnapshot({
      token: signed,
      jwks: { keys: [publicJwk] },
      expectedProjectId: "proj_snap",
    });
    expect(ok.valid).toBe(true);
    if (ok.valid) {
      expect(ok.claims.policy).toEqual(policy);
    }

    const parts = signed.split(".");
    const sigFirst = parts[2]?.[0] === "A" ? "B" : "A";
    const tampered = `${parts[0]}.${parts[1]}.${sigFirst}${parts[2]?.slice(1) ?? ""}`;
    const bad = await verifyPolicySnapshot({
      token: tampered,
      jwks: { keys: [publicJwk] },
      expectedProjectId: "proj_snap",
    });
    expect(bad.valid).toBe(false);
    if (!bad.valid) {
      expect(bad.code).toBe("invalid_signature");
    }
  });
});
