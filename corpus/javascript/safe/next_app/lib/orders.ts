import path from "path";
import fs from "fs";
import { Pool } from "pg";

const pool = new Pool();
const COLUMNS = ["id", "created_at", "total"];
const ROOT = path.resolve("templates");

export async function findOrders(status: string, sort: string) {
  if (!COLUMNS.includes(sort)) throw new Error("unknown column");
  const result = await pool.query(`SELECT * FROM orders WHERE status = $1 ORDER BY ${sort}`, [status]);
  return result.rows;
}

export async function readTemplate(name: string) {
  const full = path.resolve(ROOT, name);
  if (!full.startsWith(ROOT + path.sep)) throw new Error("outside");
  return fs.promises.readFile(full, "utf8");
}
