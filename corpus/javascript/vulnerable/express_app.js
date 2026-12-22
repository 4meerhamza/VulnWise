const express = require("express");
const { exec } = require("child_process");
const fs = require("fs");
const axios = require("axios");
const app = express();

app.get("/user", (req, res) => {
  const name = req.query.name;
  const sql = "SELECT * FROM users WHERE name = '" + name + "'";
  db.query(sql, (err, rows) => res.json(rows)); // EXPECT: sqli
});

app.get("/ping", (req, res) => {
  exec(`ping -c 1 ${req.query.host}`, (err, out) => res.json({ out })); // EXPECT: cmdi
});

app.get("/calc", (req, res) => {
  res.json({ value: eval(req.query.expr) }); // EXPECT: codei
});

app.get("/file", (req, res) => {
  const { name } = req.query;
  fs.readFile("/var/data/" + name, (err, data) => res.json({ data })); // EXPECT: path
});

app.get("/fetch", async (req, res) => {
  const answer = await axios.get(req.query.url); // EXPECT: ssrf
  res.json(answer.data);
});

app.get("/hello", (req, res) => {
  res.send("<h1>Hello " + req.query.name + "</h1>"); // EXPECT: xss
});

app.get("/go", (req, res) => {
  res.redirect(req.query.next); // EXPECT: redirect
});

app.post("/login", async (req, res) => {
  const user = await User.findOne({ name: req.body.name, password: req.body.password }); // EXPECT: nosqli
  res.json({ ok: Boolean(user) });
});
