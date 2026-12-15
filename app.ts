import express from "express";
import { Pool } from "pg";
import { createSubmissionsRouter } from "./submissions/routes";
import { createAuthRouter } from "./auth/routes";
import { createAdminRouter } from "./admin/routes";
import { createAuditLogsRouter } from "./admin/auditLogsRoute";

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const app = express();

app.use(express.json({ limit: "64kb" }));

app.use("/api/submissions", createSubmissionsRouter(pool));
app.use("/api/auth", createAuthRouter(pool));
app.use("/api/admin", createAdminRouter(pool));
app.use("/api/admin", createAuditLogsRouter(pool));

export default app;
