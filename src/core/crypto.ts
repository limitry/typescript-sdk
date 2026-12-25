import { bytesToHex, computeParamsHash } from "./canonical.ts";
import type {
  ApprovalTokenClaims,
  ApprovalTokenHeader,
  Ed25519PrivateJwk,
  Ed25519PublicJwk,
  JwksDocument,
  PolicyDocument,
  PolicySnapshotClaims,
  SignApprovalTokenInput,
  VerifyApprovalTokenInput,
  VerifyApprovalTokenResult,
  VerifyPolicySnapshotResult,
} from "./types.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const DEFAULT_APPROVAL_TTL_SECONDS = 300;
const MIN_APPROVAL_TTL_SECONDS = 60;
const MAX_APPROVAL_TTL_SECONDS = 600;
const DEFAULT_CLOCK_SKEW_SECONDS = 5;

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    const byte = bytes[i];
    if (byte !== undefined) {
      binary += String.fromCharCode(byte);
    }
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function base64UrlDecode(encoded: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(encoded) || encoded.length % 4 === 1) {
    throw new Error("Invalid base64url string");
  }
  const padded = encoded
    .replaceAll("-", "+")
    .replaceAll("_", "/")
    .padEnd(Math.ceil(encoded.length / 4) * 4, "=");
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  if (base64UrlEncode(bytes) !== encoded) {
    throw new Error("Non-canonical base64url encoding");
  }
  return bytes;
}

export function timingSafeEqual(a: string | Uint8Array, b: string | Uint8Array): boolean {
  const bytesA = typeof a === "string" ? textEncoder.encode(a) : a;
  const bytesB = typeof b === "string" ? textEncoder.encode(b) : b;
  const maxLen = Math.max(bytesA.length, bytesB.length);
  let diff = bytesA.length ^ bytesB.length;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (bytesA[i] ?? 0) ^ (bytesB[i] ?? 0);
  }
  return diff === 0;
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await globalThis.crypto.subtle.sign("HMAC", key, textEncoder.encode(message));
  return bytesToHex(new Uint8Array(sig));
}

export async function generateEd25519KeyPair(
  kid: string,
): Promise<{ publicJwk: Ed25519PublicJwk; privateJwk: Ed25519PrivateJwk }> {
  const keyPair = (await globalThis.crypto.subtle.generateKey("Ed25519", true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;

  const exportedPub = (await globalThis.crypto.subtle.exportKey("jwk", keyPair.publicKey)) as {
    x?: string;
  };
  const exportedPriv = (await globalThis.crypto.subtle.exportKey("jwk", keyPair.privateKey)) as {
    x?: string;
    d?: string;
  };

  if (!exportedPub.x || !exportedPriv.x || !exportedPriv.d) {
    throw new Error("Failed to export Ed25519 JWK components");
  }

  const publicJwk: Ed25519PublicJwk = {
    kty: "OKP",
    crv: "Ed25519",
    use: "sig",
    alg: "EdDSA",
    kid,
    x: exportedPub.x,
  };

  const privateJwk: Ed25519PrivateJwk = {
    ...publicJwk,
    d: exportedPriv.d,
  };

  return { publicJwk, privateJwk };
}

async function importPrivateKey(jwk: Ed25519PrivateJwk): Promise<CryptoKey> {
  return globalThis.crypto.subtle.importKey(
    "jwk",
    {
      kty: "OKP",
      crv: "Ed25519",
      x: jwk.x,
      d: jwk.d,
    },
    "Ed25519",
    false,
    ["sign"],
  );
}

async function importPublicKey(jwk: Ed25519PublicJwk): Promise<CryptoKey> {
  return globalThis.crypto.subtle.importKey(
    "jwk",
    {
      kty: "OKP",
      crv: "Ed25519",
      x: jwk.x,
    },
    "Ed25519",
    false,
    ["verify"],
  );
}

async function signCompactJws(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateJwk: Ed25519PrivateJwk,
): Promise<string> {
  const encodedHeader = base64UrlEncode(textEncoder.encode(JSON.stringify(header)));
  const encodedPayload = base64UrlEncode(textEncoder.encode(JSON.stringify(payload)));
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const key = await importPrivateKey(privateJwk);
  const signature = await globalThis.crypto.subtle.sign(
    "Ed25519",
    key,
    textEncoder.encode(signingInput),
  );
  return `${signingInput}.${base64UrlEncode(new Uint8Array(signature))}`;
}

interface ParsedCompactJws {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signingInput: string;
  signature: Uint8Array;
}

function parseCompactJws(token: string): ParsedCompactJws | null {
  const parts = token.split(".");
  if (parts.length !== 3) {
    return null;
  }
  const [headerB64, payloadB64, signatureB64] = parts;
  if (!headerB64 || !payloadB64 || !signatureB64) {
    return null;
  }
  try {
    const header = JSON.parse(textDecoder.decode(base64UrlDecode(headerB64))) as unknown;
    const payload = JSON.parse(textDecoder.decode(base64UrlDecode(payloadB64))) as unknown;
    if (
      header === null ||
      typeof header !== "object" ||
      Array.isArray(header) ||
      payload === null ||
      typeof payload !== "object" ||
      Array.isArray(payload)
    ) {
      return null;
    }
    return {
      header: header as Record<string, unknown>,
      payload: payload as Record<string, unknown>,
      signingInput: `${headerB64}.${payloadB64}`,
      signature: base64UrlDecode(signatureB64),
    };
  } catch {
    return null;
  }
}

export async function signApprovalToken(input: SignApprovalTokenInput): Promise<string> {
  const iat = input.claims.iat ?? Math.floor(Date.now() / 1000);
  const rawTtl =
    input.claims.exp !== undefined
      ? input.claims.exp - iat
      : (input.claims.ttlSeconds ?? DEFAULT_APPROVAL_TTL_SECONDS);

  if (
    !Number.isFinite(rawTtl) ||
    rawTtl < MIN_APPROVAL_TTL_SECONDS ||
    rawTtl > MAX_APPROVAL_TTL_SECONDS
  ) {
    throw new Error(
      `Approval token TTL must be between ${MIN_APPROVAL_TTL_SECONDS} and ${MAX_APPROVAL_TTL_SECONDS} seconds`,
    );
  }

  const header: ApprovalTokenHeader = {
    alg: "EdDSA",
    typ: "approval+jwt",
    kid: input.privateJwk.kid,
  };

  const claims: ApprovalTokenClaims = {
    iss: input.claims.iss,
    aud: input.claims.aud,
    jti: input.claims.jti,
    approval_id: input.claims.approval_id,
    tenant_id: input.claims.tenant_id,
    action: input.claims.action,
    params_hash: input.claims.params_hash,
    ...(input.claims.caller_id !== undefined ? { caller_id: input.claims.caller_id } : {}),
    approver_ref: input.claims.approver_ref,
    iat,
    exp: iat + Math.floor(rawTtl),
  };

  return signCompactJws(
    header as unknown as Record<string, unknown>,
    claims as unknown as Record<string, unknown>,
    input.privateJwk,
  );
}

function isApprovalClaimsShape(
  payload: Record<string, unknown>,
): payload is Record<string, unknown> & ApprovalTokenClaims {
  return (
    typeof payload.iss === "string" &&
    payload.iss.length > 0 &&
    typeof payload.aud === "string" &&
    payload.aud.length > 0 &&
    typeof payload.jti === "string" &&
    payload.jti.length > 0 &&
    typeof payload.approval_id === "string" &&
    payload.approval_id.length > 0 &&
    typeof payload.tenant_id === "string" &&
    payload.tenant_id.length > 0 &&
    typeof payload.action === "string" &&
    payload.action.length > 0 &&
    typeof payload.params_hash === "string" &&
    payload.params_hash.startsWith("sha256:") &&
    typeof payload.approver_ref === "string" &&
    payload.approver_ref.length > 0 &&
    typeof payload.iat === "number" &&
    Number.isFinite(payload.iat) &&
    typeof payload.exp === "number" &&
    Number.isFinite(payload.exp) &&
    (payload.caller_id === undefined || typeof payload.caller_id === "string")
  );
}

export async function verifyApprovalToken(
  input: VerifyApprovalTokenInput,
): Promise<VerifyApprovalTokenResult> {
  const parsed = parseCompactJws(input.token);
  if (!parsed) {
    return { valid: false, code: "malformed", message: "Approval token is malformed." };
  }

  const { header, payload, signingInput, signature } = parsed;
  if (
    header.alg !== "EdDSA" ||
    header.typ !== "approval+jwt" ||
    typeof header.kid !== "string" ||
    header.kid.length === 0
  ) {
    return { valid: false, code: "malformed", message: "Approval token header is invalid." };
  }

  const kid = header.kid;
  const jwk = input.jwks.keys.find(
    (k) => k.kid === kid && k.kty === "OKP" && k.crv === "Ed25519" && k.alg === "EdDSA",
  );
  if (!jwk) {
    return {
      valid: false,
      code: "unknown_kid",
      message: "Approval token signing key is unknown.",
      kid,
    };
  }

  let signatureValid = false;
  try {
    const publicKey = await importPublicKey(jwk);
    signatureValid = await globalThis.crypto.subtle.verify(
      "Ed25519",
      publicKey,
      signature as BufferSource,
      textEncoder.encode(signingInput),
    );
  } catch {
    signatureValid = false;
  }

  if (!signatureValid) {
    return {
      valid: false,
      code: "invalid_signature",
      message: "Approval token signature is invalid.",
      kid,
    };
  }

  if (!isApprovalClaimsShape(payload)) {
    return {
      valid: false,
      code: "malformed",
      message: "Approval token claims are incomplete.",
      kid,
    };
  }

  const now = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = input.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
  const maxTtl = input.maxTtlSeconds ?? MAX_APPROVAL_TTL_SECONDS;

  if (payload.exp <= payload.iat || payload.exp - payload.iat > maxTtl) {
    return {
      valid: false,
      code: "malformed",
      message: "Approval token lifetime is outside allowed bounds.",
      kid,
    };
  }

  if (now - skew >= payload.exp) {
    return {
      valid: false,
      code: "expired",
      message: "Approval token has expired.",
      kid,
    };
  }

  if (payload.iat > now + skew) {
    return {
      valid: false,
      code: "malformed",
      message: "Approval token issued-at timestamp is in the future.",
      kid,
    };
  }

  if (input.expectedIssuer !== undefined && payload.iss !== input.expectedIssuer) {
    return {
      valid: false,
      code: "issuer_mismatch",
      message: "Approval token issuer does not match.",
      kid,
    };
  }

  if (input.expectedProjectId !== undefined && payload.aud !== input.expectedProjectId) {
    return {
      valid: false,
      code: "audience_mismatch",
      message: "Approval token audience does not match.",
      kid,
    };
  }

  if (payload.tenant_id !== input.expectedTenantId) {
    return {
      valid: false,
      code: "tenant_mismatch",
      message: "Approval token tenant does not match.",
      kid,
    };
  }

  if (payload.action !== input.expectedAction) {
    return {
      valid: false,
      code: "action_mismatch",
      message: "Approval token action does not match.",
      kid,
    };
  }

  // If the token binds a caller_id, callers MUST supply matching expectedCallerId.
  if (
    payload.caller_id !== undefined &&
    (input.expectedCallerId === undefined || payload.caller_id !== input.expectedCallerId)
  ) {
    return {
      valid: false,
      code: "caller_mismatch",
      message: "Approval token caller does not match.",
      kid,
    };
  }

  const expectedHash = await computeParamsHash(input.expectedAction, input.params);
  if (!timingSafeEqual(payload.params_hash, expectedHash)) {
    return {
      valid: false,
      code: "params_mismatch",
      message: "Approval token parameters do not match the requested action.",
      kid,
    };
  }

  return {
    valid: true,
    claims: {
      iss: payload.iss,
      aud: payload.aud,
      jti: payload.jti,
      approval_id: payload.approval_id,
      tenant_id: payload.tenant_id,
      action: payload.action,
      params_hash: payload.params_hash,
      ...(payload.caller_id !== undefined ? { caller_id: payload.caller_id } : {}),
      approver_ref: payload.approver_ref,
      iat: payload.iat,
      exp: payload.exp,
    },
    kid,
  };
}

export async function signPolicySnapshot(input: {
  privateJwk: Ed25519PrivateJwk;
  iss: string;
  aud: string;
  policy: PolicyDocument;
  iat?: number;
  exp?: number;
  ttlSeconds?: number;
}): Promise<string> {
  const iat = input.iat ?? Math.floor(Date.now() / 1000);
  const exp = input.exp ?? iat + (input.ttlSeconds ?? 3600);
  const header = {
    alg: "EdDSA",
    typ: "policy-snapshot+jwt",
    kid: input.privateJwk.kid,
  };
  const payload: PolicySnapshotClaims = {
    iss: input.iss,
    aud: input.aud,
    iat,
    exp,
    policy: input.policy,
  };
  return signCompactJws(header, payload as unknown as Record<string, unknown>, input.privateJwk);
}

export async function verifyPolicySnapshot(input: {
  token: string;
  jwks: JwksDocument;
  expectedIssuer?: string;
  expectedProjectId?: string;
  nowSeconds?: number;
  clockSkewSeconds?: number;
}): Promise<VerifyPolicySnapshotResult> {
  const parsed = parseCompactJws(input.token);
  if (!parsed) {
    return { valid: false, code: "malformed", message: "Policy snapshot token is malformed." };
  }

  const { header, payload, signingInput, signature } = parsed;
  if (
    header.alg !== "EdDSA" ||
    header.typ !== "policy-snapshot+jwt" ||
    typeof header.kid !== "string" ||
    header.kid.length === 0
  ) {
    return { valid: false, code: "malformed", message: "Policy snapshot header is invalid." };
  }

  const kid = header.kid;
  const jwk = input.jwks.keys.find(
    (k) => k.kid === kid && k.kty === "OKP" && k.crv === "Ed25519" && k.alg === "EdDSA",
  );
  if (!jwk) {
    return {
      valid: false,
      code: "unknown_kid",
      message: "Policy snapshot signing key is unknown.",
      kid,
    };
  }

  let signatureValid = false;
  try {
    const publicKey = await importPublicKey(jwk);
    signatureValid = await globalThis.crypto.subtle.verify(
      "Ed25519",
      publicKey,
      signature as BufferSource,
      textEncoder.encode(signingInput),
    );
  } catch {
    signatureValid = false;
  }

  if (!signatureValid) {
    return {
      valid: false,
      code: "invalid_signature",
      message: "Policy snapshot signature is invalid.",
      kid,
    };
  }

  if (
    typeof payload.iss !== "string" ||
    typeof payload.aud !== "string" ||
    typeof payload.iat !== "number" ||
    typeof payload.exp !== "number" ||
    payload.policy === null ||
    typeof payload.policy !== "object" ||
    (payload.policy as PolicyDocument).schemaVersion !== 1
  ) {
    return { valid: false, code: "malformed", message: "Policy snapshot payload is invalid.", kid };
  }

  const now = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = input.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
  if (now - skew >= payload.exp) {
    return { valid: false, code: "expired", message: "Policy snapshot has expired.", kid };
  }

  if (input.expectedIssuer !== undefined && payload.iss !== input.expectedIssuer) {
    return {
      valid: false,
      code: "issuer_mismatch",
      message: "Policy snapshot issuer does not match.",
      kid,
    };
  }

  if (input.expectedProjectId !== undefined && payload.aud !== input.expectedProjectId) {
    return {
      valid: false,
      code: "audience_mismatch",
      message: "Policy snapshot audience does not match.",
      kid,
    };
  }

  return {
    valid: true,
    claims: {
      iss: payload.iss,
      aud: payload.aud,
      iat: payload.iat,
      exp: payload.exp,
      policy: payload.policy as PolicyDocument,
    },
    kid,
  };
}
