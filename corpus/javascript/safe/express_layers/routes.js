const express = require("express");
const session = require("express-session");
const cors = require("cors");
const mongoose = require("mongoose");
const { UserService } = require("./users.service");

const app = express();
const service = new UserService(require("./db"));
const SORT = { new: "created_at", name: "name" };
app.use(cors({ origin: "https://shop.example.com", credentials: true }));
app.use(session({ secret: process.env.SESSION_SECRET }));

app.get("/users", async (req, res) => {
  res.json([await service.find(req.query.name), await service.page(req.query.page)]);
});
app.post("/token", async (req, res) => {
  const user = await User.findOne({ email: String(req.body.email) });
  res.json(user);
});
app.get("/list", async (req, res) => {
  const column = SORT[req.query.sort] || "name";
  const rows = await db.query(`SELECT * FROM products ORDER BY ${column}`);
  if (!/^[a-z]+$/.test(req.query.shop)) return res.sendStatus(400);
  await db.query("SELECT * FROM " + req.query.shop);
  res.send("<p>" + Number(req.query.n) + "</p>");
});
