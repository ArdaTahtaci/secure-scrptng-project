const express = require("express");
const { requireLogin } = require("./session");
const Members = require("./models/members");

const router = express.Router();

router.get("/teams/:teamId/members", requireLogin, async (req, res) => {
  const team = await Members.teamForUser(req.user.id);
  if (team.id !== req.params.teamId) return res.status(403).end();
  res.json(await Members.list(req.params.teamId));
});

router.delete("/teams/:teamId/members/:memberId", requireLogin, async (req, res) => {
  await Members.remove(req.params.teamId, req.params.memberId);
  res.status(204).end();
});

module.exports = router;
