import type { GuardDecision } from "../client.ts";
import {
  buildDefaultDenyHttpPayload,
  buildDefaultRequireApprovalHttpPayload,
  type HttpGuardOptions,
} from "../http.ts";

export interface HonoContextLike {
  req: {
    header(name: string): string | undefined;
    raw?: Request;
    json<T = unknown>(): Promise<T>;
  };
  set?(key: string, value: unknown): void;
  json(data: unknown, status?: number, headers?: Record<string, string>): Response;
}

export type HonoNextLike = () => Promise<void>;

export type HonoGuardOptions<
  TContext extends HonoContextLike = HonoContextLike,
  TParams extends Record<string, unknown> = Record<string, unknown>,
> = Omit<HttpGuardOptions<TContext, TParams>, "onDeny" | "onRequireApproval"> & {
  onDeny?: (
    ctx: TContext,
    decision: Extract<GuardDecision, { decision: "deny" }>,
  ) => Response | Promise<Response>;
  onRequireApproval?: (
    ctx: TContext,
    decision: Extract<GuardDecision, { decision: "require_approval" }>,
  ) => Response | Promise<Response>;
};

export function limitryGuard<
  TContext extends HonoContextLike = HonoContextLike,
  TParams extends Record<string, unknown> = Record<string, unknown>,
>(
  options: HonoGuardOptions<TContext, TParams>,
): (ctx: TContext, next: HonoNextLike) => Promise<Response | undefined> {
  return async (ctx, next) => {
    if (options.skip && (await options.skip(ctx))) {
      await next();
      return undefined;
    }

    const tenantId = await options.getTenantId(ctx);
    const caller = await options.getCaller(ctx);
    const params = options.getParams ? await options.getParams(ctx) : ({} as TParams);
    const approvalToken =
      options.getApprovalToken?.(ctx) ?? ctx.req.header("x-approval-token") ?? undefined;
    const idempotencyKey =
      options.getIdempotencyKey?.(ctx) ?? ctx.req.header("idempotency-key") ?? undefined;
    const resourceScope = options.getResourceScope?.(ctx);
    const summary = options.getSummary?.(ctx, params);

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

    ctx.set?.("guardDecision", decision);

    if (decision.decision === "allow") {
      await next();
      return undefined;
    }

    if (decision.decision === "require_approval") {
      if (options.onRequireApproval) {
        return options.onRequireApproval(ctx, decision);
      }
      const payload = buildDefaultRequireApprovalHttpPayload(decision);
      return ctx.json(payload.body, payload.status, payload.headers);
    }

    if (options.onDeny) {
      return options.onDeny(ctx, decision);
    }
    const payload = buildDefaultDenyHttpPayload(decision);
    return ctx.json(payload.body, payload.status, payload.headers);
  };
}
