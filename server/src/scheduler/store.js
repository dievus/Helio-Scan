import { databaseEnabled, querySync, safeJsonStringify } from "../db/index.js";

export function listSchedules() {
  if (!databaseEnabled()) return [];
  return querySync("SELECT data FROM review_schedules ORDER BY next_run_at ASC NULLS LAST").rows.map((row) => row.data);
}

export function getSchedule(id) {
  if (!databaseEnabled()) return null;
  const row = querySync("SELECT data FROM review_schedules WHERE id = $1", [String(id)]).rows[0];
  return row?.data || null;
}

export function saveSchedule(schedule) {
  if (!databaseEnabled()) throw new Error("Scheduling requires PostgreSQL.");
  querySync(
    `INSERT INTO review_schedules (id, org_id, project_id, created_by, enabled, next_run_at, data)
     VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)
     ON CONFLICT (id) DO UPDATE SET
       org_id = EXCLUDED.org_id,
       project_id = EXCLUDED.project_id,
       created_by = EXCLUDED.created_by,
       enabled = EXCLUDED.enabled,
       next_run_at = EXCLUDED.next_run_at,
       data = EXCLUDED.data`,
    [
      String(schedule.id),
      schedule.org_id || null,
      schedule.project_id || null,
      schedule.created_by || null,
      schedule.enabled !== false,
      schedule.next_run_at || null,
      safeJsonStringify(schedule),
    ],
  );
  return schedule;
}

export function deleteSchedule(id) {
  if (!databaseEnabled()) return false;
  return querySync("DELETE FROM review_schedules WHERE id = $1", [String(id)]).rowCount > 0;
}

export function deleteSchedulesForProject(projectId) {
  if (!databaseEnabled() || !projectId) return 0;
  return querySync("DELETE FROM review_schedules WHERE project_id = $1", [String(projectId)]).rowCount;
}

export function dueSchedules(nowIso = new Date().toISOString()) {
  if (!databaseEnabled()) return [];
  return querySync(
    "SELECT data FROM review_schedules WHERE enabled = true AND next_run_at IS NOT NULL AND next_run_at <= $1 ORDER BY next_run_at ASC LIMIT 20",
    [nowIso],
  ).rows.map((row) => row.data);
}
