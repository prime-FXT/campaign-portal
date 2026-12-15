import crypto from "crypto";
import { Pool } from "pg";
import { AccessTokenPayload, AdminRole } from "./types";

const JWT_SECRET = process.env.JWT_SECRET || "";
const ACCESS_TOKEN_TTL_SEC = Number(process.env.ACCESS_TOKEN_TTL_SEC || 900);

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error("JWT_SECRET must be set and at least 32 characters long.");
}

function base64UrlEncode(input: Buffer | string): string {
  return Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function base64UrlDecode(segment: string): Buffer {
  const padded = segment.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + "=".repeat(padLen), "base64");
}

export function signAccessToken(payload: Omit<AccessTokenPayload, "iat" | "exp">): string {
  const now = Math.floor(Date.now() / 1000);
  const fullPayload: AccessTokenPayload = {
    ...payload,
    iat: now,
    exp: now + ACCESS_TOKEN_TTL_SEC,
  };

  const headerPart = base64UrlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payloadPart = base64UrlEncode(JSON.stringify(fullPayload));
  const signingInput = `${headerPart}.${payloadPart}`;

  const signature = crypto
    .createHmac("sha256", JWT_SECRET)
    .update(signingInput)
    .digest();

  return `${signingInput}.${base64UrlEncode(signature)}`;
}

export function verifyAccessToken(token: string): AccessTokenPayload | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;

  const [headerPart, payloadPart, sigPart] = parts;
  const signingInput = `${headerPart}.${payloadPart}`;

  const expectedSig = crypto
    .createHmac("sha256", JWT_SECRET)
    .update(signingInput)
    .digest();

  const actualSig = base64UrlDecode(sigPart);
  if (expectedSig.length !== actualSig.length) return null;
  if (!crypto.timingSafeEqual(expectedSig, actualSig)) return null;

  try {
    const parsed = JSON.parse(base64UrlDecode(payloadPart).toString("utf8")) as AccessTokenPayload;
    const now = Math.floor(Date.now() / 1000);
    if (!parsed.sub || !parsed.email || !parsed.role || typeof parsed.exp !== "number") {
      return null;
    }
    if (parsed.exp <= now) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function verifyPasswordHash(password: string, storedHash: string): boolean {
  const [saltHex, keyHex] = storedHash.split(":");
  if (!saltHex || !keyHex) return false;

  const salt = Buffer.from(saltHex, "hex");
  const expectedKey = Buffer.from(keyHex, "hex");
  const derivedKey = crypto.scryptSync(password, salt, expectedKey.length);

  if (derivedKey.length !== expectedKey.length) return false;
  return crypto.timingSafeEqual(derivedKey, expectedKey);
}

export async function writeAuthAuditLog(
  pool: Pool,
  params: {
    actorId: string | null;
    actorEmail: string;
    actorRole: AdminRole | "SYSTEM";
    action: string;
    targetId: string;
    details: Record<string, unknown>;
    ipAddress?: string;
  }
): Promise<void> {
  await pool.query(
    `INSERT INTO audit_logs
      (actor_id, actor_email, actor_role, action, target_type, target_id, details_json, ip_address)
     VALUES ($1, $2, $3, $4, 'auth', $5, $6::jsonb, $7::inet)`,
    [
      params.actorId,
      params.actorEmail,
      params.actorRole,
      params.action,
      params.targetId,
      JSON.stringify(params.details),
      params.ipAddress || null,
    ]
  );
}
