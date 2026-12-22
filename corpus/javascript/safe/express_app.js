const express = require("express");
const { execFile } = require("child_process");
const path = require("path");
const fs = require("fs");
const axios = require("axios");
const app = express();
const password = process.env.DB_PASSWORD;

app.get("/user", (req, res) => {
  db.query("SELECT * FROM users WHERE name = ?", [req.query.name], (err, rows) => res.json(rows));
});

app.get("/item", (req, res) => {
  const id = parseInt(req.query.id, 10);
  db.query("SELECT * FROM items WHERE id = " + id, (err, rows) => res.json(rows));
});

app.get("/ping", (req, res) => {
  execFile("ping", ["-c", "1", req.query.host], (err, out) => res.json({ out }));
});

app.get("/file", (req, res) => {
  const name = path.basename(req.query.name);
  fs.readFile("/var/data/" + name, (err, data) => res.json({ data }));
});

app.get("/weather", async (req, res) => {
  const answer = await axios.get("https://api.example.com/v1?city=" + encodeURIComponent(req.query.city));
  res.json(answer.data);
});

app.get("/hello", (req, res) => {
  res.render("hello", { name: req.query.name });
});

app.post("/login", async (req, res) => {
  const user = await User.findOne({ name: String(req.body.name) });
  res.cookie("session", user.id, { httpOnly: true, secure: true });
  res.json({ ok: Boolean(user) });
});

const found = /user=(\w+)/.exec("user=ali");
