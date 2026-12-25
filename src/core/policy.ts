import type {
  ConditionExpr,
  CoreEvaluationResult,
  CounterCheckPlan,
  CounterRule,
  DecisionOutcome,
  FieldCondition,
  PolicyDocument,
  PolicyEvaluationContext,
  PolicyEvaluationInput,
  PolicyRule,
} from "./types.ts";

const FORBIDDEN_SEGMENTS = new Set(["__proto__", "constructor", "prototype"]);

function resolveFieldPath(input: PolicyEvaluationInput, field: string): unknown {
  const segments = field.split(".");
  if (segments.length === 0 || segments.some((s) => s.length === 0 || FORBIDDEN_SEGMENTS.has(s))) {
    return undefined;
  }
  const root: Record<string, unknown> = {
    params: input.params,
    caller: input.caller,
    context: input.context,
    action: input.action,
    tenantId: input.tenantId,
  };
  let current: unknown = root;
  for (const segment of segments) {
    if (current === null || current === undefined || typeof current !== "object") {
      return undefined;
    }
    const obj = current as Record<string, unknown>;
    if (!Object.hasOwn(obj, segment)) {
      return undefined;
    }
    current = obj[segment];
  }
  return current;
}

function evaluateFieldCondition(input: PolicyEvaluationInput, cond: FieldCondition): boolean {
  const actual = resolveFieldPath(input, cond.field);
  const expected = cond.value;

  switch (cond.op) {
    case "exists": {
      const wantExists = expected === undefined ? true : Boolean(expected);
      const doesExist = actual !== undefined && actual !== null;
      return wantExists ? doesExist : !doesExist;
    }
    case "eq":
      return actual === expected;
    case "neq":
      return actual !== expected;
    case "gt":
      return typeof actual === "number" && typeof expected === "number" && actual > expected;
    case "gte":
      return typeof actual === "number" && typeof expected === "number" && actual >= expected;
    case "lt":
      return typeof actual === "number" && typeof expected === "number" && actual < expected;
    case "lte":
      return typeof actual === "number" && typeof expected === "number" && actual <= expected;
    case "in":
      return Array.isArray(expected) && expected.includes(actual as never);
    case "not_in":
      return Array.isArray(expected) && !expected.includes(actual as never);
    case "contains": {
      if (typeof actual === "string" && typeof expected === "string") {
        return actual.includes(expected);
      }
      if (Array.isArray(actual)) {
        return actual.includes(expected);
      }
      return false;
    }
    case "starts_with":
      return (
        typeof actual === "string" && typeof expected === "string" && actual.startsWith(expected)
      );
    case "ends_with":
      return (
        typeof actual === "string" && typeof expected === "string" && actual.endsWith(expected)
      );
    default:
      return false;
  }
}

function evaluateConditionExpr(input: PolicyEvaluationInput, expr: ConditionExpr): boolean {
  if ("all" in expr) {
    return expr.all.every((child) => evaluateConditionExpr(input, child));
  }
  if ("any" in expr) {
    return expr.any.some((child) => evaluateConditionExpr(input, child));
  }
  if ("not" in expr) {
    return !evaluateConditionExpr(input, expr.not);
  }
  return evaluateFieldCondition(input, expr);
}

function matchesActionPattern(actionKey: string, pattern: string): boolean {
  if (pattern === "*" || pattern === actionKey) {
    return true;
  }
  if (pattern.endsWith(".*")) {
    const prefix = pattern.slice(0, -1); // keep trailing "."
    return actionKey.startsWith(prefix);
  }
  return false;
}

function ruleMatches(input: PolicyEvaluationInput, rule: PolicyRule): boolean {
  if (rule.enabled === false) {
    return false;
  }

  const { actions, riskTags, environments, callerTypes } = rule.match;

  if (actions && actions.length > 0) {
    if (!actions.some((pattern) => matchesActionPattern(input.action.key, pattern))) {
      return false;
    }
  }

  if (riskTags && riskTags.length > 0) {
    if (!riskTags.some((tag) => input.action.riskTags.includes(tag))) {
      return false;
    }
  }

  if (environments && environments.length > 0) {
    if (!environments.includes(input.context.environment)) {
      return false;
    }
  }

  if (callerTypes && callerTypes.length > 0) {
    if (!callerTypes.includes(input.caller.type)) {
      return false;
    }
  }

  if (rule.when && !evaluateConditionExpr(input, rule.when)) {
    return false;
  }

  return true;
}

function sortRulesByPriority(rules: ReadonlyArray<PolicyRule>): PolicyRule[] {
  return rules
    .map((rule, index) => ({ rule, index }))
    .sort((a, b) => {
      const pA = a.rule.priority ?? 0;
      const pB = b.rule.priority ?? 0;
      if (pA !== pB) {
        return pB - pA;
      }
      return a.index - b.index;
    })
    .map((entry) => entry.rule);
}

function resolveCounterAmount(input: PolicyEvaluationInput, counter: CounterRule): number {
  if (counter.amount === undefined) {
    return 1;
  }
  if (typeof counter.amount === "number") {
    return Number.isFinite(counter.amount) && counter.amount > 0 ? counter.amount : 1;
  }
  const raw = resolveFieldPath(input, counter.amount.field);
  if (typeof raw === "number" && Number.isFinite(raw) && raw > 0) {
    return raw;
  }
  const fallback = counter.amount.default ?? 1;
  return Number.isFinite(fallback) && fallback > 0 ? fallback : 1;
}

function buildBucketKey(
  projectId: string,
  ruleId: string,
  counter: CounterRule,
  input: PolicyEvaluationInput,
): string {
  const scope = counter.scope ?? "tenant";
  switch (scope) {
    case "project":
      return `p:${projectId}:r:${ruleId}:c:${counter.id}`;
    case "caller":
      return `p:${projectId}:r:${ruleId}:c:${counter.id}:caller:${input.caller.id}`;
    case "tenant_caller":
      return `p:${projectId}:r:${ruleId}:c:${counter.id}:t:${input.tenantId}:caller:${input.caller.id}`;
    default:
      return `p:${projectId}:r:${ruleId}:c:${counter.id}:t:${input.tenantId}`;
  }
}

function buildCounterPlan(
  projectId: string,
  rule: PolicyRule,
  input: PolicyEvaluationInput,
  locked: boolean,
): CounterCheckPlan | undefined {
  if (!rule.counter) {
    return undefined;
  }
  return {
    ruleId: rule.id,
    bucketKey: buildBucketKey(projectId, rule.id, rule.counter, input),
    max: rule.counter.max,
    windowSeconds: rule.counter.windowSeconds,
    amount: resolveCounterAmount(input, rule.counter),
    onExceed: rule.counter.onExceed ?? "deny",
    ...(locked ? { locked: true } : {}),
  };
}

function clampApprovalTtl(seconds?: number): number | undefined {
  if (seconds === undefined) {
    return undefined;
  }
  if (!Number.isFinite(seconds)) {
    return undefined;
  }
  return Math.max(60, Math.min(600, Math.floor(seconds)));
}

function isPolicyDocument(
  policies: PolicyEvaluationContext | PolicyDocument,
): policies is PolicyDocument {
  return "schemaVersion" in policies;
}

/**
 * Pure, synchronous (<1ms) policy evaluation implementing the 4-phase contract:
 * 1. Locked project safety floors (non-relaxable deny, require_approval, and counter caps)
 * 2. Tenant override rules (priority-ordered first-match)
 * 3. Unlocked project default rules (priority-ordered first-match)
 * 4. Default fallback (subject to Phase 1 locked floors)
 */
export function evaluatePolicy(
  input: PolicyEvaluationInput,
  policies: PolicyEvaluationContext | PolicyDocument,
): CoreEvaluationResult {
  const projectPolicy = isPolicyDocument(policies) ? policies : policies.projectPolicy;
  const tenantPolicy = isPolicyDocument(policies) ? null : (policies.tenantPolicy ?? null);
  const effectiveVersion = tenantPolicy ? tenantPolicy.version : projectPolicy.version;

  // Phase 1: Locked project safety floors
  const lockedProjectRules = sortRulesByPriority(
    projectPolicy.rules.filter((rule) => rule.locked === true),
  );

  let lockedApprovalRule: PolicyRule | undefined;
  const lockedCounterChecks: CounterCheckPlan[] = [];
  const seenCounterRuleIds = new Set<string>();

  for (const rule of lockedProjectRules) {
    if (!ruleMatches(input, rule)) {
      continue;
    }
    if (rule.effect === "deny") {
      return {
        decision: "deny",
        reasonCode: rule.reasonCode,
        matchedRuleId: rule.id,
        policyVersion: projectPolicy.version,
        counterChecks: [],
      };
    }
    if (rule.effect === "require_approval" && !lockedApprovalRule) {
      lockedApprovalRule = rule;
    }
    const plan = buildCounterPlan(projectPolicy.projectId, rule, input, true);
    if (plan && !seenCounterRuleIds.has(plan.ruleId)) {
      seenCounterRuleIds.add(plan.ruleId);
      lockedCounterChecks.push(plan);
    }
  }

  // Phase 2: Tenant override rules
  let winningRule: PolicyRule | undefined;
  let winningVersion = effectiveVersion;

  if (tenantPolicy) {
    const tenantRules = sortRulesByPriority(tenantPolicy.rules);
    for (const rule of tenantRules) {
      if (ruleMatches(input, rule)) {
        winningRule = rule;
        winningVersion = tenantPolicy.version;
        break;
      }
    }
  }

  // Phase 3: Unlocked project default rules
  if (!winningRule) {
    const unlockedProjectRules = sortRulesByPriority(
      projectPolicy.rules.filter((rule) => rule.locked !== true),
    );
    for (const rule of unlockedProjectRules) {
      if (ruleMatches(input, rule)) {
        winningRule = rule;
        winningVersion = projectPolicy.version;
        break;
      }
    }
  }

  // Phase 4: Combine winning rule / default fallback with Phase 1 locked floors
  const baseDecision: DecisionOutcome =
    winningRule?.effect ?? tenantPolicy?.defaultEffect ?? projectPolicy.defaultEffect;

  if (baseDecision === "deny") {
    return {
      decision: "deny",
      reasonCode: winningRule?.reasonCode ?? "policy_default_deny",
      ...(winningRule ? { matchedRuleId: winningRule.id } : {}),
      policyVersion: winningVersion,
      counterChecks: [],
    };
  }

  const counterChecks: CounterCheckPlan[] = [...lockedCounterChecks];
  if (winningRule?.counter) {
    const winningPlan = buildCounterPlan(projectPolicy.projectId, winningRule, input, false);
    if (winningPlan && !seenCounterRuleIds.has(winningPlan.ruleId)) {
      seenCounterRuleIds.add(winningPlan.ruleId);
      counterChecks.push(winningPlan);
    }
  }

  if (lockedApprovalRule && baseDecision === "allow") {
    const ttl = clampApprovalTtl(lockedApprovalRule.approvalTtlSeconds);
    return {
      decision: "require_approval",
      reasonCode: lockedApprovalRule.reasonCode,
      matchedRuleId: lockedApprovalRule.id,
      policyVersion: projectPolicy.version,
      ...(ttl !== undefined ? { approvalTtlSeconds: ttl } : {}),
      counterChecks,
    };
  }

  const ttl = clampApprovalTtl(
    winningRule?.approvalTtlSeconds ?? lockedApprovalRule?.approvalTtlSeconds,
  );

  return {
    decision: baseDecision,
    reasonCode:
      winningRule?.reasonCode ??
      (baseDecision === "require_approval" ? "policy_default_approval" : "policy_default_allow"),
    ...(winningRule ? { matchedRuleId: winningRule.id } : {}),
    policyVersion: winningVersion,
    ...(ttl !== undefined ? { approvalTtlSeconds: ttl } : {}),
    counterChecks,
  };
}
