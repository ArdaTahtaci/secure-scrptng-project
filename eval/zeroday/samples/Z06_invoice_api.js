const express = require("express");
const { requireAuth } = require("./auth");
const db = require("./db");

const router = express.Router();

router.get("/api/invoices", requireAuth, async (req, res) => {
  const rows = await db.query(
    "SELECT id, amount, due_date FROM invoices WHERE account_id = $1",
    [req.user.accountId]
  );
  res.json(rows);
});

router.get("/api/invoices/:id", requireAuth, async (req, res) => {
  const rows = await db.query(
    "SELECT id, account_id, amount, due_date, billing_address, iban FROM invoices WHERE id = $1",
    [req.params.id]
  );
  if (rows.length === 0) return res.status(404).end();
  res.json(rows[0]);
});

module.exports = router;
