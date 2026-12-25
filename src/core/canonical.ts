export class CanonicalizationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CanonicalizationError";
  }
}

/**
 * Compare two strings in ascending Unicode code-point order (U+0000..U+10FFFF).
 * Matches Python's `json.dumps(..., sort_keys=True)` even when comparing BMP code points
 * in U+E000..U+FFFF against astral characters >= U+10000.
 */
export function compareCodePoints(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const cpA = a.codePointAt(i);
    const cpB = b.codePointAt(j);
    if (cpA === undefined || cpB === undefined) {
      break;
    }
    if (cpA !== cpB) {
      return cpA < cpB ? -1 : 1;
    }
    i += cpA > 0xffff ? 2 : 1;
    j += cpB > 0xffff ? 2 : 1;
  }
  if (i === a.length && j === b.length) {
    return 0;
  }
  return i === a.length ? -1 : 1;
}

function serializeValue(value: unknown): string {
  if (value === null || value === undefined) {
    return "null";
  }
  if (typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new CanonicalizationError("Cannot canonicalize non-finite number (NaN or Infinity).");
    }
    // Normalize -0 to 0
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => (item === undefined ? "null" : serializeValue(item)));
    return `[${items.join(",")}]`;
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((key) => record[key] !== undefined)
      .sort(compareCodePoints);
    const pairs = keys.map((key) => `${JSON.stringify(key)}:${serializeValue(record[key])}`);
    return `{${pairs.join(",")}}`;
  }
  throw new CanonicalizationError(`Unsupported value type for canonicalization: ${typeof value}`);
}

export function canonicalizeParams(value: unknown): string {
  if (value === undefined) {
    return "null";
  }
  return serializeValue(value);
}

const textEncoder = new TextEncoder();

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    const byte = bytes[i];
    if (byte !== undefined) {
      out += byte.toString(16).padStart(2, "0");
    }
  }
  return out;
}

export function buildParamsHashPreimage(
  action: string,
  params?: Record<string, unknown> | null,
): string {
  return `params:v1:${canonicalizeParams({ action, params: params ?? {} })}`;
}

export async function computeParamsHash(
  action: string,
  params?: Record<string, unknown> | null,
): Promise<string> {
  const preimage = buildParamsHashPreimage(action, params);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", textEncoder.encode(preimage));
  return `sha256:${bytesToHex(new Uint8Array(digest))}`;
}

const FORBIDDEN_PATH_SEGMENTS = new Set(["__proto__", "constructor", "prototype"]);

function clonePlain(value: unknown): unknown {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map(clonePlain);
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (v !== undefined) {
      out[k] = clonePlain(v);
    }
  }
  return out;
}

export function redactParams(
  params: Record<string, unknown>,
  redactPaths?: ReadonlyArray<string>,
): Record<string, unknown> {
  const cloned = clonePlain(params) as Record<string, unknown>;
  if (!redactPaths || redactPaths.length === 0) {
    return cloned;
  }
  for (const path of redactPaths) {
    const segments = path.split(".").filter((s) => s.length > 0);
    if (segments.length === 0 || segments.some((s) => FORBIDDEN_PATH_SEGMENTS.has(s))) {
      continue;
    }
    let cursor: Record<string, unknown> = cloned;
    for (let i = 0; i < segments.length - 1; i += 1) {
      const seg = segments[i];
      if (seg === undefined) {
        break;
      }
      const next = cursor[seg];
      if (next === null || typeof next !== "object" || Array.isArray(next)) {
        cursor = {};
        break;
      }
      cursor = next as Record<string, unknown>;
    }
    const last = segments[segments.length - 1];
    if (last !== undefined && Object.hasOwn(cursor, last)) {
      cursor[last] = "[REDACTED]";
    }
  }
  return cloned;
}
