import { NextFunction, Response } from "express";
import { verifyAccessToken } from "./cryptoAndAudit";
import { AdminRole, AuthenticatedRequest } from "./types";

export const AUTH_COOKIE_NAME = "admin_access_token";

function extractBearerOrCookieToken(req: AuthenticatedRequest): string | null {
  const authHeader = req.header("Authorization");
  if (authHeader && authHeader.startsWith("Bearer ")) {
    const bearerToken = authHeader.slice("Bearer ".length).trim();
    if (bearerToken) return bearerToken;
  }

  const cookieHeader = req.header("Cookie");
  if (cookieHeader) {
    const cookies = cookieHeader.split(";").map((c) => c.trim());
    for (const part of cookies) {
      const eqIdx = part.indexOf("=");
      if (eqIdx === -1) continue;
      const name = part.slice(0, eqIdx).trim();
      if (name === AUTH_COOKIE_NAME) {
        return decodeURIComponent(part.slice(eqIdx + 1).trim());
      }
    }
  }

  return null;
}

export function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const token = extractBearerOrCookieToken(req);
  if (!token) {
    res.status(401).json({ error: "Authentication required." });
    return;
  }

  const payload = verifyAccessToken(token);
  if (!payload) {
    res.status(401).json({ error: "Invalid or expired session token." });
    return;
  }

  req.user = {
    id: payload.sub,
    email: payload.email,
    role: payload.role,
  };
  next();
}

export function requireRole(allowedRoles: AdminRole[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: "Authentication required." });
      return;
    }

    if (!allowedRoles.includes(req.user.role)) {
      res.status(403).json({
        error: "Forbidden: insufficient role permissions.",
        requiredRoles: allowedRoles,
      });
      return;
    }

    next();
  };
}
