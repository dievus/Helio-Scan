import fs from "node:fs";

/**
 * Remove a directory tree without ever throwing. Dynamic-scan evidence can be
 * created by a privileged helper; a permission failure must not crash the API
 * or leave a project delete half-finished. The caller still deletes the
 * database record; leftover files are a maintenance concern, not a failed
 * delete.
 */
export function safeRemoveDir(target, { remove = fs.rmSync } = {}) {
  if (!target) return false;
  try {
    remove(target, { recursive: true, force: true });
    return true;
  } catch {
    return false;
  }
}
