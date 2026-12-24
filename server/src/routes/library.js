import express from "express";
import { userCan } from "../accounts.js";
import { getLibraryClass, librarySummary, listLibraryEntries } from "../library.js";

function scopeFor(req) {
  // Administrators already have cross-organization visibility in the rest of
  // the application. They also see historical classes that were ingested from
  // report artifacts whose review row no longer exists (org_id = '').
  return userCan(req.user, "library") ? null : (req.user?.org_id || null);
}

export function createLibraryRoutes() {
  const router = express.Router();

  router.get("/summary", (req, res) => {
    try {
      res.json(librarySummary({ orgId: scopeFor(req) }));
    } catch (error) {
      res.status(500).json({ error: String(error?.message || error).slice(0, 300) });
    }
  });

  router.get("/", (req, res) => {
    try {
      const result = listLibraryEntries({
        orgId: scopeFor(req),
        q: String(req.query.q || "").slice(0, 120),
        family: String(req.query.family || "").slice(0, 120),
        status: String(req.query.status || "").slice(0, 40),
        sort: String(req.query.sort || "last_seen").slice(0, 40),
        dir: String(req.query.dir || "desc").slice(0, 8),
        limit: Number(req.query.limit) || 100,
        offset: Number(req.query.offset) || 0,
      });
      res.json(result);
    } catch (error) {
      res.status(500).json({ error: String(error?.message || error).slice(0, 300) });
    }
  });

  router.get("/classes/:id", (req, res) => {
    try {
      const result = getLibraryClass(req.params.id);
      if (!result) return res.status(404).json({ error: "Library entry not found." });
      res.json(result);
    } catch (error) {
      res.status(500).json({ error: String(error?.message || error).slice(0, 300) });
    }
  });

  return router;
}
