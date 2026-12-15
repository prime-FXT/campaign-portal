import { Response, Router } from "express";
import { Pool } from "pg";
import { requireAuth, requireRole } from "../auth/middleware";
import { AuthenticatedRequest } from "../auth/types";

interface AuditLogRow {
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

const ACTION_FILTER_REGEX = /^[A-Z0-9_]{2,64}$/;

export function createAuditLogsRouter(pool: Pool): Router {
  const router = Router();

  router.get(
    "/audit-logs",
    requireAuth,
    requireRole(["ADMIN", "REVIEWER"]),
    async (req: AuthenticatedRequest, res: Response) => {
      const page = Math.max(1, Number.parseInt(String(req.query.page || "1"), 10) || 1);
      const limit = Math.min(100, Math.max(1, Number.parseInt(String(req.query.limit || "25"), 10) || 25));
      const offset = (page - 1) * limit;

      const rawAction = typeof req.query.action === "string" ? req.query.action.trim().toUpperCase() : "";
      const actionFilter = rawAction && rawAction !== "ALL" && ACTION_FILTER_REGEX.test(rawAction)
        ? rawAction
        : null;

      const searchQuery = typeof req.query.q === "string" ? req.query.q.trim() : "";

      const whereClauses: string[] = [];
      const params: unknown[] = [];

      if (actionFilter) {
        params.push(actionFilter);
        whereClauses.push(`a.action = $${params.length}`);
      }

      if (searchQuery) {
        params.push(`%${searchQuery}%`);
        const idx = params.length;
        whereClauses.push(
          `(a.actor_email ILIKE $${idx}
            OR a.actor_role ILIKE $${idx}
            OR a.action ILIKE $${idx}
            OR a.target_type ILIKE $${idx}
            OR a.target_id ILIKE $${idx}
            OR a.details_json::text ILIKE $${idx})`
        );
      }

      const whereSql = whereClauses.length ? `WHERE ${whereClauses.join(" AND ")}` : "";

      try {
        const countResult = await pool.query<{ total: string }>(
          `SELECT COUNT(*)::text AS total
           FROM audit_logs a
           ${whereSql}`,
          params
        );
        const total = Number.parseInt(countResult.rows[0]?.total || "0", 10);

        const dataParams = [...params, limit, offset];
        const rowsResult = await pool.query<AuditLogRow>(
          `SELECT
             a.id,
             a.actor_id,
             a.actor_email,
             a.actor_role,
             a.action,
             a.target_type,
             a.target_id,
             a.details_json,
             a.ip_address::text AS ip_address,
             a.created_at
           FROM audit_logs a
           ${whereSql}
           ORDER BY a.created_at DESC, a.id DESC
           LIMIT $${dataParams.length - 1}
           OFFSET $${dataParams.length}`,
          dataParams
        );

        const items = rowsResult.rows.map((row) => ({
          id: row.id,
          actorId: row.actor_id,
          actorEmail: row.actor_email,
          actorRole: row.actor_role,
          action: row.action,
          targetType: row.target_type,
          targetId: row.target_id,
          details: row.details_json,
          ipAddress: row.ip_address,
          createdAt: row.created_at,
        }));

        res.status(200).json({
          items,
          pagination: {
            page,
            limit,
            total,
            totalPages: Math.max(1, Math.ceil(total / limit)),
          },
        });
      } catch (err) {
        console.error("GET /api/admin/audit-logs error:", err);
        res.status(500).json({ error: "Failed to load audit logs." });
      }
    }
  );

  return router;
}
