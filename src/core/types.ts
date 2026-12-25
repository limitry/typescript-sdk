export type RiskTag =
  "financial" | "destructive" | "external_comms" | "security" | "velocity" | "production";

export type FailMode = "closed" | "open";

export type DecisionOutcome = "allow" | "deny" | "require_approval";

export type CallerType = "agent" | "api_key" | "service" | "human";

export type ConditionOperator =
  | "eq"
  | "neq"
  | "gt"
  | "gte"
  | "lt"
  | "lte"
  | "in"
  | "not_in"
  | "contains"
  | "starts_with"
  | "ends_with"
  | "exists";

export type ConditionValue =
  string | number | boolean | null | ReadonlyArray<string | number | boolean>;

export interface FieldCondition {
  field: string;
  op: ConditionOperator;
  value?: ConditionValue;
}

export type ConditionExpr =
  | FieldCondition
  | { all: ReadonlyArray<ConditionExpr> }
  | { any: ReadonlyArray<ConditionExpr> }
  | { not: ConditionExpr };

export type CounterScope = "tenant" | "caller" | "tenant_caller" | "project";

export interface CounterRule {
  id: string;
  max: number;
  windowSeconds: number;
  scope?: CounterScope;
  amount?: number | { field: string; default?: number };
  onExceed?: "deny" | "require_approval";
}

export interface PolicyRuleMatch {
  actions?: ReadonlyArray<string>;
  riskTags?: ReadonlyArray<RiskTag>;
  environments?: ReadonlyArray<string>;
  callerTypes?: ReadonlyArray<CallerType>;
}

export interface PolicyRule {
  id: string;
  description?: string;
  enabled?: boolean;
  priority?: number;
  locked?: boolean;
  match: PolicyRuleMatch;
  when?: ConditionExpr;
  effect: DecisionOutcome;
  counter?: CounterRule;
  reasonCode: string;
  approvalTtlSeconds?: number;
}

export interface PolicyDocument {
  schemaVersion: 1;
  projectId: string;
  tenantId: string | null;
  version: number;
  defaultEffect: DecisionOutcome;
  rules: ReadonlyArray<PolicyRule>;
  issuedAt: string;
}

export interface PolicyEvaluationInput {
  action: {
    key: string;
    riskTags: ReadonlyArray<RiskTag>;
  };
  tenantId: string;
  params: Record<string, unknown>;
  caller: {
    id: string;
    type: CallerType;
    scopes?: ReadonlyArray<string>;
    metadata?: Record<string, string | number | boolean>;
  };
  context: {
    environment: string;
    resourceScope?: string;
  };
}

export interface CounterCheckPlan {
  ruleId: string;
  bucketKey: string;
  max: number;
  windowSeconds: number;
  amount: number;
  onExceed: "deny" | "require_approval";
  locked?: boolean;
}

export interface CoreEvaluationResult {
  decision: DecisionOutcome;
  reasonCode: string;
  matchedRuleId?: string;
  policyVersion: number;
  approvalTtlSeconds?: number;
  counterChecks: ReadonlyArray<CounterCheckPlan>;
}

export interface PolicyEvaluationContext {
  projectPolicy: PolicyDocument;
  tenantPolicy?: PolicyDocument | null;
}

export interface Ed25519PublicJwk {
  kty: "OKP";
  crv: "Ed25519";
  use: "sig";
  alg: "EdDSA";
  kid: string;
  x: string;
}

export interface Ed25519PrivateJwk extends Ed25519PublicJwk {
  d: string;
}

export interface JwksDocument {
  keys: ReadonlyArray<Ed25519PublicJwk>;
}

export interface ApprovalTokenHeader {
  alg: "EdDSA";
  typ: "approval+jwt";
  kid: string;
}

export interface ApprovalTokenClaims {
  iss: string;
  aud: string;
  jti: string;
  approval_id: string;
  tenant_id: string;
  action: string;
  params_hash: string;
  caller_id?: string;
  approver_ref: string;
  iat: number;
  exp: number;
}

export type ApprovalTokenFailureCode =
  | "malformed"
  | "unknown_kid"
  | "invalid_signature"
  | "expired"
  | "issuer_mismatch"
  | "audience_mismatch"
  | "tenant_mismatch"
  | "action_mismatch"
  | "caller_mismatch"
  | "params_mismatch";

export type VerifyApprovalTokenResult =
  | { valid: true; claims: ApprovalTokenClaims; kid: string }
  | { valid: false; code: ApprovalTokenFailureCode; message: string; kid?: string };

export interface SignApprovalTokenInput {
  privateJwk: Ed25519PrivateJwk;
  claims: Omit<ApprovalTokenClaims, "iat" | "exp"> & {
    iat?: number;
    exp?: number;
    ttlSeconds?: number;
  };
}

export interface VerifyApprovalTokenInput {
  token: string;
  jwks: JwksDocument;
  expectedTenantId: string;
  expectedAction: string;
  params?: Record<string, unknown> | null;
  expectedProjectId?: string;
  expectedIssuer?: string;
  /**
   * Expected caller ID. REQUIRED whenever the approval token carries a `caller_id` claim;
   * omitting `expectedCallerId` on a caller-bound token fails verification with `caller_mismatch`.
   */
  expectedCallerId?: string;
  nowSeconds?: number;
  clockSkewSeconds?: number;
  maxTtlSeconds?: number;
}

export interface PolicySnapshotClaims {
  iss: string;
  aud: string;
  iat: number;
  exp: number;
  policy: PolicyDocument;
}

export type VerifyPolicySnapshotResult =
  | { valid: true; claims: PolicySnapshotClaims; kid: string }
  | {
      valid: false;
      code:
        | "malformed"
        | "unknown_kid"
        | "invalid_signature"
        | "expired"
        | "issuer_mismatch"
        | "audience_mismatch";
      message: string;
      kid?: string;
    };
