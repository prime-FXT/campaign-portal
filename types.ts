import { Request } from "express";

export type AdminRole = "ADMIN" | "REVIEWER";

export interface AuthenticatedUser {
  id: string;
  email: string;
  role: AdminRole;
}

export interface AccessTokenPayload {
  sub: string;
  email: string;
  role: AdminRole;
  iat?: number;
  exp?: number;
}

export interface AuthenticatedRequest extends Request {
  user?: AuthenticatedUser;
}
