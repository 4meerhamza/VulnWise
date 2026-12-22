const express = require("express");
const { exec } = require("child_process");
const router = express.Router();

router.get("/payments", (req, res) => {
  const customer = req.query.customer;
  const sql = "SELECT * FROM payments WHERE customer = '" + customer + "'";
  db.query(sql, (err, rows) => res.json(rows));
});

router.get("/export", (req, res) => {
  exec(`export-payments --month ${req.query.month}`, () => res.json({ ok: true }));
});

module.exports = router;
