import type { GuardDecision } from "../client.ts";
import {
  buildDefaultDenyHttpPayload,
  buildDefaultRequireApprovalHttpPayload,
  type HttpGuardOptions,
} from "../http.ts";

export interface ExpressRequestLike {
  headers: Record<string, string | string[] | undefined>;
  body?: unknown;
  guardDecision?: GuardDecision;
}

export interface ExpressResponseLike {
  status(code: number): ExpressResponseLike;
  setHeader(name: string, value: string): void;
  json(body: unknown): void;
}

export type ExpressNextLike = (err?: unknown) => void;

export type ExpressGuardOptions<
  TReq extends ExpressRequestLike = ExpressRequestLike,
  TRes extends ExpressResponseLike = ExpressResponseLike,
  TParams extends Record<string, unknown> = Record<string, unknown>,
> = Omit<HttpGuardOptions<TReq, TParams>, "onDeny" | "onRequireApproval"> & {
  onDeny?: (
    req: TReq,
    res: TRes,
    decision: Extract<GuardDecision, { decision: "deny" }>,
  ) => void | Promise<void>;
  onRequireApproval?: (
    req: TReq,
    res: TRes,
    decision: Extract<GuardDecision, { decision: "require_approval" }>,
  ) => void | Promise<void>;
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

export function limitryGuard<
  TReq extends ExpressRequestLike = ExpressRequestLike,
  TRes extends ExpressResponseLike = ExpressResponseLike,
  TParams extends Record<string, unknown> = Record<string, unknown>,
>(
  options: ExpressGuardOptions<TReq, TRes, TParams>,
): (req: TReq, res: TRes, next: ExpressNextLike) => void {
  return (req, res, next) => {
    void (async () => {
      if (options.skip && (await options.skip(req))) {
        next();
        return;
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
        next();
        return;
      }

      if (decision.decision === "require_approval") {
        if (options.onRequireApproval) {
          await options.onRequireApproval(req, res, decision);
          return;
        }
        const payload = buildDefaultRequireApprovalHttpPayload(decision);
        for (const [k, v] of Object.entries(payload.headers)) {
          res.setHeader(k, v);
        }
        res.status(payload.status).json(payload.body);
        return;
      }

      if (options.onDeny) {
        await options.onDeny(req, res, decision);
        return;
      }
      const payload = buildDefaultDenyHttpPayload(decision);
      for (const [k, v] of Object.entries(payload.headers)) {
        res.setHeader(k, v);
      }
      res.status(payload.status).json(payload.body);
    })().catch((err) => next(err));
  };
}
