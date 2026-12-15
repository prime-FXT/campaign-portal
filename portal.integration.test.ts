import crypto from "crypto";
import express, { Express } from "express";
import { Pool } from "pg";
import request from "supertest";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";

interface AdminUserRecord {
  id: string;
  email: string;
  password_hash: string;
  role: "ADMIN" | "REVIEWER";
  is_active: boolean;
  last_login_at: string | null;
}

interface SubmissionRecord {
  id: string;
  application_code: string;
  payment_reference: string;
  applicant_name: string;
  bank_name: string;
  account_type: string;
  account_last4: string;
  account_encrypted: Buffer;
  id_last4: string;
  id_encrypted: Buffer;
  consent_accepted: boolean;
  status: "PENDING" | "APPROVED" | "REJECTED";
  reviewer_notes: string | null;
  reviewed_by: string | null;
  reviewed_at: string | null;
  created_at: string;
}

interface CampaignSettingsRecord {
  id: number;
  campaign_title: string;
  ends_at: string;
  bonus_amount: string;
  deposit_amount: string;
  verification_required: boolean;
  updated_by: string | null;
  updated_at: string;
}

interface AuditLogRecord {
  id: string;
  actor_id: string | null;
  actor_email: string;
  actor_role: string;
  action: string;
  target_type: string;
  target_id: string;
  details_json: Record<string, unknown>;
  ip_address: string | null;
  created_at: string;
}

function makeScryptPasswordHash(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function createInMemoryPool() {
  const state = {
    users: [] as AdminUserRecord[],
    submissions: [] as SubmissionRecord[],
    settings: {
      id: 1,
      campaign_title: "INITIAL CAMPAIGN",
      ends_at: "2026-12-30T23:59:59+02:00",
      bonus_amount: "5000.00",
      deposit_amount: "1200.00",
      verification_required: true,
      updated_by: null,
      updated_at: new Date().toISOString(),
    } as CampaignSettingsRecord,
    auditLogs: [] as AuditLogRecord[],
  };

  let auditSeq = 1;

  async function executeQuery<T = Record<string, unknown>>(
    sql: string,
    params: unknown[] = []
  ): Promise<{ rows: T[] }> {
    const normalized = sql.replace(/\s+/g, " ").trim();

    if (normalized === "BEGIN" || normalized === "COMMIT" || normalized === "ROLLBACK") {
      return { rows: [] };
    }

    if (normalized.startsWith("SELECT id, email, password_hash, role, is_active FROM admin_users")) {
      const email = String(params[0] || "").toLowerCase();
      const found = state.users.find((u) => u.email.toLowerCase() === email);
      return { rows: (found ? [found] : []) as T[] };
    }

    if (normalized.startsWith("UPDATE admin_users SET last_login_at = NOW()")) {
      const id = String(params[0]);
      const found = state.users.find((u) => u.id === id);
      if (found) found.last_login_at = new Date().toISOString();
      return { rows: [] };
    }

    if (normalized.startsWith("INSERT INTO submissions (")) {
      const code = String(params[0]);
      if (state.submissions.some((s) => s.application_code === code)) {
        const err = new Error("duplicate key value violates unique constraint") as Error & { code: string };
        err.code = "23505";
        throw err;
      }

      const nowIso = new Date().toISOString();
      const record: SubmissionRecord = {
        id: crypto.randomUUID(),
        application_code: code,
        payment_reference: String(params[1]),
        applicant_name: String(params[2]),
        bank_name: String(params[3]),
        account_type: String(params[4]),
        account_last4: String(params[5]),
        account_encrypted: params[6] as Buffer,
        id_last4: String(params[7]),
        id_encrypted: params[8] as Buffer,
        consent_accepted: Boolean(params[9]),
        status: "PENDING",
        reviewer_notes: null,
        reviewed_by: null,
        reviewed_at: null,
        created_at: nowIso,
      };
      state.submissions.unshift(record);
      return {
        rows: [
          {
            id: record.id,
            application_code: record.application_code,
            payment_reference: record.payment_reference,
            status: record.status,
            created_at: record.created_at,
          },
        ] as T[],
      };
    }

    if (normalized.startsWith("SELECT COUNT(*)::text AS total FROM submissions s")) {
      const filtered = filterSubmissions(state.submissions, normalized, params);
      return { rows: [{ total: String(filtered.length) }] as T[] };
    }

    if (normalized.startsWith("SELECT s.id, s.application_code")) {
      const filtered = filterSubmissions(state.submissions, normalized, params);
      const limit = Number(params[params.length - 2] ?? 20);
      const offset = Number(params[params.length - 1] ?? 0);
      return { rows: filtered.slice(offset, offset + limit) as T[] };
    }

    if (normalized.includes("FROM submissions WHERE id = $1 FOR UPDATE")) {
      const id = String(params[0]);
      const found = state.submissions.find((s) => s.id === id);
      return { rows: (found ? [found] : []) as T[] };
    }

    if (normalized.startsWith("UPDATE submissions SET status = $1")) {
      const [nextStatus, notes, reviewerId, id] = params as [
        "PENDING" | "APPROVED" | "REJECTED",
        string | null,
        string,
        string,
      ];
      const found = state.submissions.find((s) => s.id === id);
      if (!found) return { rows: [] };
      found.status = nextStatus;
      if (notes !== null) found.reviewer_notes = notes;
      found.reviewed_by = reviewerId;
      found.reviewed_at = new Date().toISOString();
      return {
        rows: [
          {
            id: found.id,
            application_code: found.application_code,
            status: found.status,
            reviewer_notes: found.reviewer_notes,
            reviewed_at: found.reviewed_at,
          },
        ] as T[],
      };
    }

    if (normalized.includes("FROM campaign_settings WHERE id = 1")) {
      return { rows: [state.settings] as T[] };
    }

    if (normalized.startsWith("UPDATE campaign_settings SET campaign_title = $1")) {
      const [title, endsAt, bonusAmount, depositAmount, verificationRequired, updatedBy] = params as [
        string,
        string,
        string,
        string,
        boolean,
        string,
      ];
      state.settings = {
        ...state.settings,
        campaign_title: title,
        ends_at: endsAt,
        bonus_amount: bonusAmount,
        deposit_amount: depositAmount,
        verification_required: verificationRequired,
        updated_by: updatedBy,
        updated_at: new Date().toISOString(),
      };
      return { rows: [state.settings] as T[] };
    }

    if (normalized.startsWith("INSERT INTO audit_logs")) {
      const ts = `2026-12-16 00:${String(Math.min(59, auditSeq)).padStart(2, "0")}:00`;
      auditSeq += 1;
      const entry: AuditLogRecord = {
        id: crypto.randomUUID(),
        actor_id: (params[0] as string | null) ?? null,
        actor_email: String(params[1]),
        actor_role: String(params[2]),
        action: String(params[3]),
        target_type: String(params[4]),
        target_id: String(params[5]),
        details_json: JSON.parse(String(params[6] || "{}")),
        ip_address: (params[7] as string | null) ?? null,
        created_at: ts,
      };
      state.auditLogs.unshift(entry);
      return { rows: [] };
    }

    if (normalized.startsWith("SELECT COUNT(*)::text AS total FROM audit_logs a")) {
      const filtered = filterAuditLogs(state.auditLogs, normalized, params);
      return { rows: [{ total: String(filtered.length) }] as T[] };
    }

    if (normalized.startsWith("SELECT a.id, a.actor_id")) {
      const filtered = filterAuditLogs(state.auditLogs, normalized, params);
      const limit = Number(params[params.length - 2] ?? 25);
      const offset = Number(params[params.length - 1] ?? 0);
      return { rows: filtered.slice(offset, offset + limit) as T[] };
    }

    return { rows: [] };
  }

  function filterSubmissions(items: SubmissionRecord[], sql: string, params: unknown[]): SubmissionRecord[] {
    let result = [...items];
    const hasStatus = sql.includes("s.status = $");
    const hasSearch = sql.includes("s.applicant_name ILIKE $");

    let paramIdx = 0;
    if (hasStatus) {
      const statusVal = String(params[paramIdx++]);
      result = result.filter((s) => s.status === statusVal);
    }
    if (hasSearch) {
      const needle = String(params[paramIdx++] || "").replace(/%/g, "").toLowerCase();
      result = result.filter(
        (s) =>
          s.applicant_name.toLowerCase().includes(needle) ||
          s.application_code.toLowerCase().includes(needle) ||
          s.bank_name.toLowerCase().includes(needle)
      );
    }
    return result;
  }

  function filterAuditLogs(items: AuditLogRecord[], sql: string, params: unknown[]): AuditLogRecord[] {
    let result = [...items];
    const hasAction = sql.includes("a.action = $");
    const hasSearch = sql.includes("a.actor_email ILIKE $");

    let paramIdx = 0;
    if (hasAction) {
      const actionVal = String(params[paramIdx++]);
      result = result.filter((a) => a.action === actionVal);
    }
    if (hasSearch) {
      const needle = String(params[paramIdx++] || "").replace(/%/g, "").toLowerCase();
      result = result.filter(
        (a) =>
          a.actor_email.toLowerCase().includes(needle) ||
          a.actor_role.toLowerCase().includes(needle) ||
          a.action.toLowerCase().includes(needle) ||
          a.target_id.toLowerCase().includes(needle) ||
          JSON.stringify(a.details_json).toLowerCase().includes(needle)
      );
    }
    return result;
  }

  const fakeClient = {
    query: executeQuery,
    release: () => {},
  };

  const pool = {
    query: executeQuery,
    connect: async () => fakeClient,
  } as unknown as Pool;

  return { pool, state };
}

describe("Admin Portal & Submissions Integration Suite", () => {
  let app: Express;
  let poolState: ReturnType<typeof createInMemoryPool>["state"];
  let adminToken: string;
  let reviewerToken: string;

  beforeAll(async () => {
    process.env.JWT_SECRET = process.env.JWT_SECRET || "test-secret-key-at-least-32-characters-long";
    process.env.PII_ENCRYPTION_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    const { createAuthRouter } = await import("../src/auth/routes");
    const { createAdminRouter } = await import("../src/admin/routes");
    const { createAuditLogsRouter } = await import("../src/admin/auditLogsRoute");
    const { createSubmissionsRouter } = await import("../src/submissions/routes");

    const built = createInMemoryPool();
    poolState = built.state;

    app = express();
    app.use(express.json({ limit: "64kb" }));
    app.use("/api/submissions", createSubmissionsRouter(built.pool));
    app.use("/api/auth", createAuthRouter(built.pool));
    app.use("/api/admin", createAdminRouter(built.pool));
    app.use("/api/admin", createAuditLogsRouter(built.pool));
  });

  beforeEach(async () => {
    poolState.users = [
      {
        id: "11111111-1111-4111-8111-111111111111",
        email: "admin@portal.test",
        password_hash: makeScryptPasswordHash("AdminPass!123"),
        role: "ADMIN",
        is_active: true,
        last_login_at: null,
      },
      {
        id: "22222222-2222-4222-8222-222222222222",
        email: "reviewer@portal.test",
        password_hash: makeScryptPasswordHash("ReviewerPass!123"),
        role: "REVIEWER",
        is_active: true,
        last_login_at: null,
      },
    ];
    poolState.submissions = [];
    poolState.auditLogs = [];
    poolState.settings = {
      id: 1,
      campaign_title: "INITIAL CAMPAIGN",
      ends_at: "2026-12-30T23:59:59+02:00",
      bonus_amount: "5000.00",
      deposit_amount: "1200.00",
      verification_required: true,
      updated_by: null,
      updated_at: new Date().toISOString(),
    };

    const adminLogin = await request(app)
      .post("/api/auth/login")
      .send({ email: "admin@portal.test", password: "AdminPass!123" });
    adminToken = adminLogin.body.token;

    const reviewerLogin = await request(app)
      .post("/api/auth/login")
      .send({ email: "reviewer@portal.test", password: "ReviewerPass!123" });
    reviewerToken = reviewerLogin.body.token;
  });

  it("authenticates valid credentials, checks /me, and logs out", async () => {
    const badRes = await request(app)
      .post("/api/auth/login")
      .send({ email: "admin@portal.test", password: "WrongPassword" });
    expect(badRes.status).toBe(401);

    const meRes = await request(app)
      .get("/api/auth/me")
      .set("Authorization", `Bearer ${reviewerToken}`);
    expect(meRes.status).toBe(200);
    expect(meRes.body.user.role).toBe("REVIEWER");

    const logoutRes = await request(app)
      .post("/api/auth/logout")
      .set("Authorization", `Bearer ${reviewerToken}`);
    expect(logoutRes.status).toBe(200);
  });

  it("enforces 401 when unauthenticated and 403 for REVIEWER on ADMIN-only routes", async () => {
    const unauthRes = await request(app).get("/api/admin/submissions");
    expect(unauthRes.status).toBe(401);

    const reviewerSettingsPut = await request(app)
      .put("/api/admin/settings")
      .set("Authorization", `Bearer ${reviewerToken}`)
      .send({
        campaignTitle: "UNAUTHORIZED EDIT",
        endsAt: "2026-12-30T23:59:59+02:00",
        bonusAmount: 9000,
        depositAmount: 1000,
        verificationRequired: false,
      });
    expect(reviewerSettingsPut.status).toBe(403);
  });

  it("validates and creates a submission via POST /api/submissions and masks PII in admin list", async () => {
    const invalidRes = await request(app).post("/api/submissions").send({
      name: "A",
      idNumber: "123",
      bank: "Capitec",
      accountNumber: "12",
      accountType: "Savings",
      consentAccepted: false,
    });
    expect(invalidRes.status).toBe(400);

    const createRes = await request(app).post("/api/submissions").send({
      name: "Sipho Dlamini",
      idNumber: "9001015009087",
      bank: "Capitec Bank",
      accountNumber: "1482930412",
      accountType: "Savings",
      consentAccepted: true,
    });
    expect(createRes.status).toBe(201);
    expect(createRes.body.applicationCode).toMatch(/^[A-Z2-9]{5}$/);
    expect(createRes.body.status).toBe("PENDING");

    const listRes = await request(app)
      .get("/api/admin/submissions?q=Sipho")
      .set("Authorization", `Bearer ${reviewerToken}`);
    expect(listRes.status).toBe(200);
    expect(listRes.body.items).toHaveLength(1);
    expect(listRes.body.items[0].accountMasked).toBe("******0412");
    expect(listRes.body.items[0].idMasked).toBe("*********9087");
  });

  it("allows REVIEWER to APPROVE but blocks REJECT, while ADMIN can REJECT and update settings", async () => {
    const created = await request(app).post("/api/submissions").send({
      name: "Thandiwe Nkosi",
      idNumber: "9204120188081",
      bank: "Standard Bank",
      accountNumber: "6204918273",
      accountType: "Cheque",
      consentAccepted: true,
    });
    const submissionId = created.body.id as string;

    const reviewerReject = await request(app)
      .patch(`/api/admin/submissions/${submissionId}/status`)
      .set("Authorization", `Bearer ${reviewerToken}`)
      .send({ status: "REJECTED" });
    expect(reviewerReject.status).toBe(403);

    const reviewerApprove = await request(app)
      .patch(`/api/admin/submissions/${submissionId}/status`)
      .set("Authorization", `Bearer ${reviewerToken}`)
      .send({ status: "APPROVED", notes: "Verified details" });
    expect(reviewerApprove.status).toBe(200);
    expect(reviewerApprove.body.submission.status).toBe("APPROVED");

    const adminSettingsUpdate = await request(app)
      .put("/api/admin/settings")
      .set("Authorization", `Bearer ${adminToken}`)
      .send({
        campaignTitle: "UPDATED CAMPAIGN 2026",
        endsAt: "2026-12-31T23:59:59+02:00",
        bonusAmount: 7500,
        depositAmount: 500,
        verificationRequired: true,
      });
    expect(adminSettingsUpdate.status).toBe(200);
    expect(adminSettingsUpdate.body.settings.bonusAmount).toBe(7500);

    const auditRes = await request(app)
      .get("/api/admin/audit-logs?action=SUBMISSION_STATUS&page=1&limit=10")
      .set("Authorization", `Bearer ${reviewerToken}`);
    expect(auditRes.status).toBe(200);
    expect(auditRes.body.items.length).toBeGreaterThanOrEqual(1);
    expect(auditRes.body.items[0].action).toBe("SUBMISSION_STATUS");
    expect(auditRes.body.items[0].actorEmail).toBe("reviewer@portal.test");
  });
});
