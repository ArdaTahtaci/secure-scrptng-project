const express = require("express");
const { execFile } = require("child_process");

const app = express();
const HOST_RE = /^(?=.{1,253}$)([a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$/;

app.get("/tools/dns", (req, res) => {
  const host = String(req.query.host || "");
  if (!HOST_RE.test(host)) {
    return res.status(400).json({ error: "invalid host name" });
  }
  execFile("dig", ["+short", host], { timeout: 5000 }, (err, stdout) => {
    if (err) return res.status(502).json({ error: "lookup failed" });
    res.json({ host, records: stdout.trim().split("\n").filter(Boolean) });
  });
});

app.listen(8080);
