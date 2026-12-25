import type { ActionDefinition, GuardDecision, LimitryClient } from "./client.ts";
import type { FailMode } from "./core/types.ts";
import type { CallerContext } from "./webhooks.ts";

export interface HttpGuardOptions<
  TContext,
  TParams extends Record<string, unknown> = Record<string, unknown>,
> {
  client: LimitryClient;
  action: string | ActionDefinition<TParams>;
  getTenantId: (ctx: TContext) => string | Promise<string>;
  getCaller: (ctx: TContext) => CallerContext | Promise<CallerContext>;
  getParams?: (ctx: TContext) => TParams | Promise<TParams>;
  skip?: (ctx: TContext) => boolean | Promise<boolean>;
  getApprovalToken?: (ctx: TContext) => string | undefined;
  getIdempotencyKey?: (ctx: TContext) => string | undefined;
  getResourceScope?: (ctx: TContext) => string | undefined;
  getSummary?: (ctx: TContext, params: TParams) => string;
  failMode?: FailMode;
  onDeny?: (ctx: TContext, decision: Extract<GuardDecision, { decision: "deny" }>) => unknown;
  onRequireApproval?: (
    ctx: TContext,
    decision: Extract<GuardDecision, { decision: "require_approval" }>,
  ) => unknown;
}

export interface DefaultHttpPayload {
  status: number;
  headers: Record<string, string>;
  body: Record<string, unknown>;
}

/**
 * Build completely unbranded default HTTP error payloads per CONTRACTS.md §5.3.
 */
export function buildDefaultDenyHttpPayload(
  decision: Extract<GuardDecision, { decision: "deny" }>,
): DefaultHttpPayload {
  if (decision.reasonCode === "rate_limit_exceeded") {
    const retryAfter = decision.counter?.retryAfterSeconds;
    return {
      status: 429,
      headers: {
        "Content-Type": "application/json",
        ...(retryAfter !== undefined ? { "Retry-After": String(retryAfter) } : {}),
      },
      body: {
        error: {
          code: "rate_limit_exceeded",
          message: decision.message,
          ...(retryAfter !== undefined ? { retry_after_seconds: retryAfter } : {}),
        },
      },
    };
  }

  return {
    status: 403,
    headers: { "Content-Type": "application/json" },
    body: {
      error: {
        code: "action_denied",
        reason: decision.reasonCode,
        message: decision.message,
      },
    },
  };
}

export function buildDefaultRequireApprovalHttpPayload(
  decision: Extract<GuardDecision, { decision: "require_approval" }>,
): DefaultHttpPayload {
  return {
    status: 403,
    headers: { "Content-Type": "application/json" },
    body: {
      error: {
        code: "approval_required",
        message: decision.message,
        approval_id: decision.approval.id,
        expires_at: decision.approval.expiresAt,
        retry_header: "X-Approval-Token",
      },
    },
  };
}

export function buildDefaultResponse(payload: DefaultHttpPayload): Response {
  return new Response(JSON.stringify(payload.body), {
    status: payload.status,
    headers: payload.headers,
  });
}

export interface GuardRequestOptions<
  TParams extends Record<string, unknown> = Record<string, unknown>,
> extends Omit<HttpGuardOptions<Request, TParams>, "getParams" | "onDeny" | "onRequireApproval"> {
  params?: TParams;
  getParams?: (req: Request) => TParams | Promise<TParams>;
  onDeny?: (
    req: Request,
    decision: Extract<GuardDecision, { decision: "deny" }>,
  ) => Response | Promise<Response>;
  onRequireApproval?: (
    req: Request,
    decision: Extract<GuardDecision, { decision: "require_approval" }>,
  ) => Response | Promise<Response>;
}

async function readJsonFromClonedRequest(request: Request): Promise<Record<string, unknown>> {
  const contentType = request.headers.get("content-type") ?? "";
  if (!contentType.toLowerCase().includes("application/json")) {
    return {};
  }
  try {
    const parsed = (await request.clone().json()) as unknown;
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return {};
  } catch {
    return {};
  }
}

/**
 * Standard Web Fetch helper. Uses pre-parsed `params` when supplied, or clones the `Request`
 * before reading JSON so the caller's original request stream remains unread.
 */
export async function guardRequest<
  TParams extends Record<string, unknown> = Record<string, unknown>,
>(
  request: Request,
  options: GuardRequestOptions<TParams>,
): Promise<
  | { allowed: true; decision: Extract<GuardDecision, { decision: "allow" }> | null }
  | { allowed: false; decision: Exclude<GuardDecision, { decision: "allow" }>; response: Response }
> {
  if (options.skip && (await options.skip(request))) {
    return { allowed: true, decision: null };
  }

  const tenantId = await options.getTenantId(request);
  const caller = await options.getCaller(request);
  const params =
    options.params !== undefined
      ? options.params
      : options.getParams
        ? await options.getParams(request)
        : ((await readJsonFromClonedRequest(request)) as TParams);

  const approvalToken =
    options.getApprovalToken?.(request) ?? request.headers.get("x-approval-token") ?? undefined;
  const idempotencyKey =
    options.getIdempotencyKey?.(request) ?? request.headers.get("idempotency-key") ?? undefined;
  const resourceScope = options.getResourceScope?.(request);
  const summary = options.getSummary?.(request, params);

  const decision = await options.client.evaluate({
    action: options.action,
    tenantId,
    params,
    caller,
    ...(approvalToken ? { approvalToken } : {}),
    ...(idempotencyKey ? { idempotencyKey } : {}),
    ...(resourceScope ? { resourceScope } : {}),
    ...(summary ? { summary } : {}),
    ...(options.failMode ? { failMode: options.failMode } : {}),
  });

  if (decision.decision === "allow") {
    return { allowed: true, decision };
  }

  if (decision.decision === "require_approval") {
    const response = options.onRequireApproval
      ? await options.onRequireApproval(request, decision)
      : buildDefaultResponse(buildDefaultRequireApprovalHttpPayload(decision));
    return { allowed: false, decision, response };
  }

  const response = options.onDeny
    ? await options.onDeny(request, decision)
    : buildDefaultResponse(buildDefaultDenyHttpPayload(decision));
  return { allowed: false, decision, response };
}
