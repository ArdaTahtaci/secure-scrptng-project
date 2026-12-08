const express = require("express");
const bcrypt = require("bcrypt");
const users = require("./users");

const app = express();
app.use(express.urlencoded({ extended: false }));

app.post("/login", async (req, res) => {
  const user = await users.findByEmail(req.body.email);
  if (!user || !(await bcrypt.compare(req.body.password, user.passwordHash))) {
    return res.status(401).send("Invalid credentials");
  }
  req.session.userId = user.id;
  const next = req.query.returnTo || "/dashboard";
  res.redirect(next);
});

module.exports = app;
