import { Request, Response, Router } from "express";
import { Pool } from "pg";
import { z } from "zod";
import { signAccessToken, verifyPasswordHash, writeAuthAuditLog } from "./cryptoAndAudit";
import { AUTH_COOKIE_NAME, requireAuth } from "./middleware";
import { AdminRole, AuthenticatedRequest } from "./types";

const loginSchema = z.object({
  email: z.string().email().max(255),
  password: z.string().min(1).max(256),
});

export function createAuthRouter(pool: Pool): Router {
  const router = Router();
  const isProd = process.env.NODE_ENV === "production";

  function setAuthCookie(res: Response, token: string): void {
    res.cookie(AUTH_COOKIE_NAME, token, {
      httpOnly: true,
      secure: isProd,
      sameSite: "strict",
      path: "/",
      maxAge: Number(process.env.ACCESS_TOKEN_TTL_SEC || 900) * 1000,
    });
  }

  function clearAuthCookie(res: Response): void {
    res.clearCookie(AUTH_COOKIE_NAME, {
      httpOnly: true,
      secure: isProd,
      sameSite: "strict",
      path: "/",
    });
  }

  router.post("/login", async (req: Request, res: Response) => {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "Valid email and password are required." });
      return;
    }

    const normalizedEmail = parsed.data.email.trim().toLowerCase();
    const clientIp = req.ip;

    try {
      const result = await pool.query<{
        id: string;
        email: string;
        password_hash: string;
        role: AdminRole;
        is_active: boolean;
      }>(
        `SELECT id, email, password_hash, role, is_active
         FROM admin_users
         WHERE LOWER(email) = $1
         LIMIT 1`,
        [normalizedEmail]
      );

      const user = result.rows[0];
      if (!user || !user.is_active || !verifyPasswordHash(parsed.data.password, user.password_hash)) {
        await writeAuthAuditLog(pool, {
          actorId: user?.id ?? null,
          actorEmail: normalizedEmail,
          actorRole: "SYSTEM",
          action: "SESSION_LOGIN_FAILED",
          targetId: normalizedEmail,
          details: { reason: "invalid_credentials_or_inactive_user" },
          ipAddress: clientIp,
        }).catch(() => {});

        res.status(401).json({ error: "Invalid email or password." });
        return;
      }

      await pool.query(
        `UPDATE admin_users SET last_login_at = NOW() WHERE id = $1`,
        [user.id]
      );

      const token = signAccessToken({
        sub: user.id,
        email: user.email,
        role: user.role,
      });

      setAuthCookie(res, token);

      await writeAuthAuditLog(pool, {
        actorId: user.id,
        actorEmail: user.email,
        actorRole: user.role,
        action: "SESSION_LOGIN",
        targetId: user.id,
        details: { role: user.role },
        ipAddress: clientIp,
      }).catch(() => {});

      res.status(200).json({
        user: {
          id: user.id,
          email: user.email,
          role: user.role,
        },
        token,
      });
    } catch (err) {
      console.error("Login error:", err);
      res.status(500).json({ error: "Authentication service error." });
    }
  });

  router.post("/logout", requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    clearAuthCookie(res);

    if (req.user) {
      await writeAuthAuditLog(pool, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        actorRole: req.user.role,
        action: "SESSION_LOGOUT",
        targetId: req.user.id,
        details: {},
        ipAddress: req.ip,
      }).catch(() => {});
    }

    res.status(200).json({ message: "Logged out." });
  });

  router.get("/me", requireAuth, (req: AuthenticatedRequest, res: Response) => {
    res.status(200).json({ user: req.user });
  });

  return router;
}
