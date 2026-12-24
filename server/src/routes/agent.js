import express from "express";
import { currentSessionToken } from "../auth.js";
import { askProjectAgent, getProjectAgentState, resetProjectAgent } from "../agent/project-agent.js";

export function createProjectAgentRoutes() {
  const router = express.Router();

  router.get("/:id/agent", (req, res) => {
    try {
      res.json(getProjectAgentState({
        projectId: req.params.id,
        user: req.user,
        focusReviewId: req.query.review_id ? String(req.query.review_id) : null,
      }));
    } catch (error) {
      res.status(error.status || 400).json({ error: error.message || "Could not load the project agent." });
    }
  });

  router.post("/:id/agent", async (req, res) => {
    try {
      const result = await askProjectAgent({
        projectId: req.params.id,
        user: req.user,
        message: req.body?.message,
        apply: req.body?.apply === true,
        focusReviewId: req.body?.review_id ? String(req.body.review_id) : null,
        ip: req.ip || req.socket?.remoteAddress || null,
        sessionToken: currentSessionToken(req),
      });
      res.json(result);
    } catch (error) {
      res.status(error.status || 502).json({ error: error.message || "The project agent could not answer." });
    }
  });

  router.delete("/:id/agent", (req, res) => {
    try {
      res.json(resetProjectAgent({ projectId: req.params.id, user: req.user }));
    } catch (error) {
      res.status(error.status || 400).json({ error: error.message || "Could not reset the project agent." });
    }
  });

  return router;
}
