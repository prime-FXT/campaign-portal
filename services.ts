import crypto from "crypto";
import { PoolClient } from "pg";
import { AdminRole } from "../auth/types";

const PII_ENC_KEY_HEX = process.env.PII_ENCRYPTION_KEY || "";

function getAesKey(): Buffer | null {
  if (!PII_ENC_KEY_HEX) return null;
  const buf = Buffer.from(PII_ENC_KEY_HEX, "hex");
  if (buf.length !== 32) {
    throw new Error("PII_ENCRYPTION_KEY must be a 64-character hex string (32 bytes).");
  }
  return buf;
}

export function encryptSensitiveField(plainText: string): Buffer {
  const key = getAesKey();
  if (!key) {
    return Buffer.from(plainText, "utf8");
  }
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(plainText, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return Buffer.concat([iv, authTag, encrypted]);
}

export function maskAccountNumber(last4: string): string {
  return `******${last4}`;
}

export function maskNationalId(last4: string): string {
  return `*********${last4}`;
}

export interface AuditLogInput {
  actorId: string | null;
  actorEmail: string;
  actorRole: AdminRole | "SYSTEM";
  action: string;
  targetType: string;
  targetId: string;
  details: Record<string, unknown>;
  ipAddress?: string;
}

export async function insertAuditLog(client: PoolClient, entry: AuditLogInput): Promise<void> {
  await client.query(
    `INSERT INTO audit_logs
      (actor_id, actor_email, actor_role, action, target_type, target_id, details_json, ip_address)
     VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8::inet)`,
    [
      entry.actorId,
      entry.actorEmail,
      entry.actorRole,
      entry.action,
      entry.targetType,
      entry.targetId,
      JSON.stringify(entry.details),
      entry.ipAddress || null,
    ]
  );
}
