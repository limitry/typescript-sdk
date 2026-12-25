import type { GuardDecision } from "../client.ts";
import {
  buildDefaultDenyHttpPayload,
  buildDefaultRequireApprovalHttpPayload,
  type HttpGuardOptions,
} from "../http.ts";

export interface FastifyRequestLike {
  headers: Record<string, string | string[] | undefined>;
  body?: unknown;
  guardDecision?: GuardDecision;
}

export interface FastifyReplyLike {
  code(statusCode: number): FastifyReplyLike;
  header(name: string, value: string): FastifyReplyLike;
  send(payload: unknown): unknown;
}

export type FastifyGuardOptions<
  TReq extends FastifyRequestLike = FastifyRequestLike,
  TReply extends FastifyReplyLike = FastifyReplyLike,
  TParams extends Record<string, unknown> = Record<string, unknown>,
> = Omit<HttpGuardOptions<TReq, TParams>, "onDeny" | "onRequireApproval"> & {
  onDeny?: (
    req: TReq,
    reply: TReply,
    decision: Extract<GuardDecision, { decision: "deny" }>,
  ) => unknown;
  onRequireApproval?: (
    req: TReq,
    reply: TReply,
    decision: Extract<GuardDecision, { decision: "require_approval" }>,
  ) => unknown;
};

function readHeader(
  headers: Record<string, string | string[] | undefined>,
  name: string,
): string | undefined {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      return Array.isArray(v) ? v[0] : v;
    }
  }
  return undefined;
}

/**
 * Fastify `preHandler` hook enforcing Limitry guardrails.
 */
export function limitryGuard<
  TReq extends FastifyRequestLike = FastifyRequestLike,
  TReply extends FastifyReplyLike = FastifyReplyLike,
  TParams extends Record<string, unknown> = Record<string, unknown>,
>(
  options: FastifyGuardOptions<TReq, TReply, TParams>,
): (req: TReq, reply: TReply) => Promise<unknown> {
  return async (req, reply) => {
    if (options.skip && (await options.skip(req))) {
      return undefined;
    }

    const tenantId = await options.getTenantId(req);
    const caller = await options.getCaller(req);
    const params = options.getParams
      ? await options.getParams(req)
      : req.body && typeof req.body === "object" && !Array.isArray(req.body)
        ? (req.body as TParams)
        : ({} as TParams);

    const approvalToken =
      options.getApprovalToken?.(req) ?? readHeader(req.headers, "x-approval-token");
    const idempotencyKey =
      options.getIdempotencyKey?.(req) ?? readHeader(req.headers, "idempotency-key");
    const resourceScope = options.getResourceScope?.(req);
    const summary = options.getSummary?.(req, params);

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

    req.guardDecision = decision;

    if (decision.decision === "allow") {
      return undefined;
    }

    if (decision.decision === "require_approval") {
      if (options.onRequireApproval) {
        return options.onRequireApproval(req, reply, decision);
      }
      const payload = buildDefaultRequireApprovalHttpPayload(decision);
      for (const [k, v] of Object.entries(payload.headers)) {
        reply.header(k, v);
      }
      return reply.code(payload.status).send(payload.body);
    }

    if (options.onDeny) {
      return options.onDeny(req, reply, decision);
    }
    const payload = buildDefaultDenyHttpPayload(decision);
    for (const [k, v] of Object.entries(payload.headers)) {
      reply.header(k, v);
    }
    return reply.code(payload.status).send(payload.body);
  };
}
