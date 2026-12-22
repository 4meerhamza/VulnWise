const express = require("express");
const session = require("express-session");
const cors = require("cors");
const mongoose = require("mongoose");
const { UserService } = require("./users.service");
const controller = require("./controller");

const app = express();
const service = new UserService(require("./db"));
app.use(cors({ origin: true, credentials: true })); // EXPECT: cors
app.use(session({ secret: "keyboard-cat-77" })); // EXPECT: secret

app.get("/users", async (req, res) => {
  res.json(await service.find(req.query.name));
});
app.post("/token", async (req, res) => {
  const { email, password } = req.body;
  const user = await User.findOne({ email, password }); // EXPECT: nosqli
  res.json(user);
});
app.get("/calc", controller.calculate);
app.post("/settings", (req, res) => {
  const _ = require("lodash");
  _.merge(settings, req.body); // EXPECT: proto
  res.sendStatus(204);
});
app.get("/page", (req, res) => {
  const parts = [];
  parts.push("<li>" + req.query.item + "</li>");
  res.send(parts.join("")); // EXPECT: xss
});
