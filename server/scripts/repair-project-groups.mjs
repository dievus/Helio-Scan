import {
  createProject,
  deleteProject,
  findAccessibleProjectByName,
  findProjectById,
  findUserById,
  getMembership,
} from "../src/accounts.js";
import { store } from "../src/store.js";

const GENERIC_PROJECT_NAMES = new Set([
  "folder upload",
  "directory upload",
  "dropped folder",
  "upload",
  "repository",
]);

function projectUser(review, project) {
  const user = findUserById(review.created_by) || findUserById(project?.owner_id);
  if (!user) return null;
  const orgId = review.org_id || project?.org_id || user.org_id || null;
  const membership = orgId ? getMembership(orgId, user.id) : null;
  return {
    ...user,
    org_id: orgId,
    org_role: membership?.role || (user.role === "admin" ? "admin" : null),
  };
}

let moved = 0;
const oldProjectIds = new Set();

for (const review of store.list()) {
  const appName = String(review.app_name || "").trim();
  if (!appName) continue;

  const project = review.project_id ? findProjectById(review.project_id) : null;
  const projectName = String(project?.name || "").trim().toLowerCase();
  if (project && !GENERIC_PROJECT_NAMES.has(projectName) && project.name === appName) continue;
  if (project && !GENERIC_PROJECT_NAMES.has(projectName)) continue;
  if (project) oldProjectIds.add(project.id);

  const user = projectUser(review, project);
  if (!user) {
    console.warn(`[repair-projects] skipped ${review.id}: no owning account`);
    continue;
  }

  let target = findAccessibleProjectByName(appName, user);
  if (!target) {
    target = createProject({
      name: appName,
      ownerId: review.created_by || project?.owner_id || user.id,
      orgId: review.org_id || project?.org_id || user.org_id || null,
    });
  }

  store.update(review.id, { project_id: target.id, project: target.name });
  moved += 1;
  console.log(`[repair-projects] ${review.id}: ${project?.name || "none"} -> ${target.name}`);
}

for (const id of oldProjectIds) {
  const stillUsed = store.list().some((review) => review.project_id === id);
  if (stillUsed) continue;
  if (deleteProject(id)) console.log(`[repair-projects] removed empty project ${id}`);
}

console.log(`[repair-projects] moved ${moved} review(s).`);
