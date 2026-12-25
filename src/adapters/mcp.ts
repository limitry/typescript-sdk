import type { ActionDefinition, GuardDecision, LimitryClient } from "../client.ts";
import type { FailMode } from "../core/types.ts";
import type { CallerContext } from "../webhooks.ts";

export interface McpToolResult {
  isError?: boolean;
  content: Array<{ type: "text"; text: string } | Record<string, unknown>>;
  structuredContent?: Record<string, unknown>;
}

export interface McpGuardOptions<TArgs extends Record<string, unknown>, TExtra = unknown> {
  client: LimitryClient;
  action: string | ActionDefinition<TArgs>;
  getTenantId: (args: TArgs, extra: TExtra) => string | Promise<string>;
  getCaller: (args: TArgs, extra: TExtra) => CallerContext | Promise<CallerContext>;
  approvalTokenArg?: string;
  idempotencyKeyArg?: string;
  getResourceScope?: (args: TArgs, extra: TExtra) => string | undefined;
  getSummary?: (args: TArgs) => string;
  failMode?: FailMode;
  formatDeny?: (decision: Extract<GuardDecision, { decision: "deny" }>) => McpToolResult;
  formatRequireApproval?: (
    decision: Extract<GuardDecision, { decision: "require_approval" }>,
  ) => McpToolResult;
}

function defaultFormatRequireApproval(
  decision: Extract<GuardDecision, { decision: "require_approval" }>,
  approvalTokenArg: string,
): McpToolResult {
  return {
    isError: true,
    content: [
      {
        type: "text",
        text: `Approval required before executing this action. Reference ID: ${decision.approval.id} (expires ${decision.approval.expiresAt}). Ask the user to approve this request, then retry with the provided ${approvalTokenArg}.`,
      },
    ],
    structuredContent: {
      status: "approval_required",
      approvalId: decision.approval.id,
      expiresAt: decision.approval.expiresAt,
      retryParameter: approvalTokenArg,
    },
  };
}

function defaultFormatDeny(decision: Extract<GuardDecision, { decision: "deny" }>): McpToolResult {
  return {
    isError: true,
    content: [
      {
        type: "text",
        text: decision.message,
      },
    ],
    structuredContent: {
      status: "denied",
      reason: decision.reasonCode,
      ...(decision.counter?.retryAfterSeconds !== undefined
        ? { retryAfterSeconds: decision.counter.retryAfterSeconds }
        : {}),
    },
  };
}

/**
 * Wrap an MCP tool handler with Limitry guardrails.
 * Extracts and strips `approvalToken` (and `idempotencyKey`) BEFORE computing `params_hash`
 * and BEFORE invoking the underlying tool handler so initial and retried calls produce
 * byte-identical `params_hash` digests.
 */
export function wrapMcpTool<
  TArgs extends Record<string, unknown>,
  TExtra = unknown,
  TResult extends McpToolResult = McpToolResult,
>(
  options: McpGuardOptions<TArgs, TExtra>,
  handler: (
    args: TArgs,
    extra: TExtra,
    decision: Extract<GuardDecision, { decision: "allow" }>,
  ) => Promise<TResult>,
): (
  args: TArgs & { approvalToken?: string; idempotencyKey?: string },
  extra: TExtra,
) => Promise<McpToolResult> {
  const approvalTokenArg = options.approvalTokenArg ?? "approvalToken";
  const idempotencyKeyArg = options.idempotencyKeyArg ?? "idempotencyKey";

  return async (rawArgs, extra) => {
    const cleanArgs: Record<string, unknown> = {};
    let approvalToken: string | undefined;
    let idempotencyKey: string | undefined;

    for (const [key, value] of Object.entries(rawArgs ?? {})) {
      if (key === approvalTokenArg) {
        if (typeof value === "string" && value.length > 0) {
          approvalToken = value;
        }
        continue;
      }
      if (key === idempotencyKeyArg) {
        if (typeof value === "string" && value.length > 0) {
          idempotencyKey = value;
        }
        continue;
      }
      cleanArgs[key] = value;
    }

    const typedArgs = cleanArgs as TArgs;
    const tenantId = await options.getTenantId(typedArgs, extra);
    const caller = await options.getCaller(typedArgs, extra);
    const resourceScope = options.getResourceScope?.(typedArgs, extra);
    const summary = options.getSummary?.(typedArgs);

    const decision = await options.client.evaluate({
      action: options.action,
      tenantId,
      params: typedArgs,
      caller,
      ...(approvalToken ? { approvalToken } : {}),
      ...(idempotencyKey ? { idempotencyKey } : {}),
      ...(resourceScope ? { resourceScope } : {}),
      ...(summary ? { summary } : {}),
      ...(options.failMode ? { failMode: options.failMode } : {}),
    });

    if (decision.decision === "allow") {
      return handler(typedArgs, extra, decision);
    }

    if (decision.decision === "require_approval") {
      return options.formatRequireApproval
        ? options.formatRequireApproval(decision)
        : defaultFormatRequireApproval(decision, approvalTokenArg);
    }

    return options.formatDeny ? options.formatDeny(decision) : defaultFormatDeny(decision);
  };
}

export interface CreateMcpGuardBaseOptions<TExtra = unknown> {
  client: LimitryClient;
  getTenantId: (args: Record<string, unknown>, extra: TExtra) => string | Promise<string>;
  getCaller: (
    args: Record<string, unknown>,
    extra: TExtra,
  ) => CallerContext | Promise<CallerContext>;
  approvalTokenArg?: string;
  idempotencyKeyArg?: string;
  formatDeny?: (decision: Extract<GuardDecision, { decision: "deny" }>) => McpToolResult;
  formatRequireApproval?: (
    decision: Extract<GuardDecision, { decision: "require_approval" }>,
  ) => McpToolResult;
}

export function createMcpGuard<TExtra = unknown>(base: CreateMcpGuardBaseOptions<TExtra>) {
  return function guardTool<
    TArgs extends Record<string, unknown>,
    TResult extends McpToolResult = McpToolResult,
  >(
    action: string | ActionDefinition<TArgs>,
    handler: (
      args: TArgs,
      extra: TExtra,
      decision: Extract<GuardDecision, { decision: "allow" }>,
    ) => Promise<TResult>,
    overrides?: Partial<Omit<McpGuardOptions<TArgs, TExtra>, "client" | "action">>,
  ) {
    return wrapMcpTool<TArgs, TExtra, TResult>(
      {
        client: base.client,
        action,
        getTenantId: overrides?.getTenantId ?? base.getTenantId,
        getCaller: overrides?.getCaller ?? base.getCaller,
        approvalTokenArg: overrides?.approvalTokenArg ?? base.approvalTokenArg,
        idempotencyKeyArg: overrides?.idempotencyKeyArg ?? base.idempotencyKeyArg,
        formatDeny: overrides?.formatDeny ?? base.formatDeny,
        formatRequireApproval: overrides?.formatRequireApproval ?? base.formatRequireApproval,
        ...(overrides?.getResourceScope ? { getResourceScope: overrides.getResourceScope } : {}),
        ...(overrides?.getSummary ? { getSummary: overrides.getSummary } : {}),
        ...(overrides?.failMode ? { failMode: overrides.failMode } : {}),
      },
      handler,
    );
  };
}
