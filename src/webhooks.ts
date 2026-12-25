import { hmacSha256Hex, timingSafeEqual } from "./core/crypto.ts";
import type { CallerType, RiskTag } from "./core/types.ts";

export type ApprovalStatus = "pending" | "approved" | "denied" | "expired" | "consumed";

export interface CallerContext {
  id: string;
  type: CallerType;
  name?: string;
  scopes?: ReadonlyArray<string>;
  metadata?: Record<string, string | number | boolean>;
}

export interface ApprovalRecord {
  id: string;
  tenantId: string;
  action: string;
  riskTags: ReadonlyArray<RiskTag>;
  status: ApprovalStatus;
  summary: string;
  params: Record<string, unknown>;
  paramsHash: string;
  caller: CallerContext;
  environment: string;
  resourceScope?: string;
  matchedRuleId?: string;
  approverRef?: string;
  resolutionNote?: string;
  createdAt: string;
  expiresAt: string;
  resolvedAt?: string;
}

export interface WebhookEventBase<TType extends string, TData> {
  id: string;
  apiVersion: "2026-01";
  type: TType;
  createdAt: string;
  projectId: string;
  tenantId: string;
  data: TData;
}

export type ApprovalRequestedEvent = WebhookEventBase<
  "approval.requested",
  {
    approval: ApprovalRecord;
  }
>;

export type ApprovalResolvedEvent = WebhookEventBase<
  "approval.resolved",
  {
    approval: ApprovalRecord;
  }
>;

export type PolicyUpdatedEvent = WebhookEventBase<
  "policy.updated",
  {
    scope: "project" | "tenant";
    tenantId: string | null;
    version: number;
    updatedAt: string;
  }
>;

export type LimitryWebhookEvent =
  ApprovalRequestedEvent | ApprovalResolvedEvent | PolicyUpdatedEvent;

export class WebhookVerificationError extends Error {
  readonly code:
    | "missing_headers"
    | "invalid_timestamp"
    | "timestamp_out_of_tolerance"
    | "invalid_signature"
    | "invalid_payload";

  constructor(
    code:
      | "missing_headers"
      | "invalid_timestamp"
      | "timestamp_out_of_tolerance"
      | "invalid_signature"
      | "invalid_payload",
    message: string,
  ) {
    super(message);
    this.name = "WebhookVerificationError";
    this.code = code;
  }
}

export type HeaderSource = Headers | Record<string, string | string[] | undefined>;

const textDecoder = new TextDecoder();

function getHeader(headers: HeaderSource, name: string): string | undefined {
  if (headers instanceof Headers) {
    return headers.get(name) ?? undefined;
  }
  const target = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === target) {
      if (Array.isArray(value)) {
        return value[0];
      }
      return value;
    }
  }
  return undefined;
}

function decodeRawBody(rawBody: string | Uint8Array): string {
  return typeof rawBody === "string" ? rawBody : textDecoder.decode(rawBody);
}

export async function signWebhookPayload(input: {
  rawBody: string | Uint8Array;
  timestamp: number;
  secret: string;
}): Promise<string> {
  const body = decodeRawBody(input.rawBody);
  const digest = await hmacSha256Hex(input.secret, `${input.timestamp}.${body}`);
  return `v1=${digest}`;
}

export interface VerifyWebhookSignatureInput {
  rawBody: string | Uint8Array;
  headers: HeaderSource;
  secret: string | ReadonlyArray<string>;
  toleranceSeconds?: number;
  nowSeconds?: number;
}

export type VerifyWebhookSignatureResult =
  | { valid: true; timestamp: number }
  | {
      valid: false;
      code:
        | "missing_headers"
        | "invalid_timestamp"
        | "timestamp_out_of_tolerance"
        | "invalid_signature";
      message: string;
    };

export async function verifyWebhookSignature(
  input: VerifyWebhookSignatureInput,
): Promise<VerifyWebhookSignatureResult> {
  const signatureHeader = getHeader(input.headers, "x-limitry-signature");
  const timestampHeader = getHeader(input.headers, "x-limitry-timestamp");

  if (!signatureHeader || !timestampHeader) {
    return {
      valid: false,
      code: "missing_headers",
      message: "Missing required webhook signature or timestamp headers.",
    };
  }

  if (!/^\d+$/.test(timestampHeader.trim())) {
    return {
      valid: false,
      code: "invalid_timestamp",
      message: "Webhook timestamp header must be a Unix epoch integer.",
    };
  }

  const timestamp = Number.parseInt(timestampHeader.trim(), 10);
  const now = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  const tolerance = input.toleranceSeconds ?? 300;

  if (Math.abs(now - timestamp) > tolerance) {
    return {
      valid: false,
      code: "timestamp_out_of_tolerance",
      message: "Webhook timestamp is outside the allowed replay tolerance window.",
    };
  }

  const candidateSigs = signatureHeader
    .split(/[\s,]+/)
    .map((part) => part.trim())
    .filter((part) => part.startsWith("v1="))
    .map((part) => part.slice(3));

  if (candidateSigs.length === 0) {
    return {
      valid: false,
      code: "invalid_signature",
      message: "No v1 webhook signature present.",
    };
  }

  const secrets = typeof input.secret === "string" ? [input.secret] : input.secret;
  const body = decodeRawBody(input.rawBody);
  const signedPayload = `${timestamp}.${body}`;

  for (const secret of secrets) {
    const expected = await hmacSha256Hex(secret, signedPayload);
    for (const candidate of candidateSigs) {
      if (timingSafeEqual(expected, candidate)) {
        return { valid: true, timestamp };
      }
    }
  }

  return {
    valid: false,
    code: "invalid_signature",
    message: "Webhook signature verification failed.",
  };
}

const VALID_EVENT_TYPES = new Set(["approval.requested", "approval.resolved", "policy.updated"]);

export async function constructWebhookEvent(
  input: VerifyWebhookSignatureInput,
): Promise<LimitryWebhookEvent> {
  const verification = await verifyWebhookSignature(input);
  if (!verification.valid) {
    throw new WebhookVerificationError(verification.code, verification.message);
  }

  const body = decodeRawBody(input.rawBody);
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    throw new WebhookVerificationError("invalid_payload", "Webhook body is not valid JSON.");
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new WebhookVerificationError("invalid_payload", "Webhook payload must be a JSON object.");
  }

  const event = parsed as Record<string, unknown>;
  if (
    typeof event.id !== "string" ||
    event.apiVersion !== "2026-01" ||
    typeof event.type !== "string" ||
    !VALID_EVENT_TYPES.has(event.type) ||
    typeof event.createdAt !== "string" ||
    typeof event.projectId !== "string" ||
    typeof event.tenantId !== "string" ||
    event.data === null ||
    typeof event.data !== "object"
  ) {
    throw new WebhookVerificationError(
      "invalid_payload",
      "Webhook payload is missing required event envelope fields.",
    );
  }

  return event as unknown as LimitryWebhookEvent;
}
