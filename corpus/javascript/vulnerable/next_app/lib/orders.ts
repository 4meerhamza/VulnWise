import { Pool } from "pg";

const pool = new Pool();

export async function findOrders(status: string, sort: string) {
  const text = `SELECT * FROM orders WHERE status = '${status}' ORDER BY ${sort}`;
  const result = await pool.query(text); // EXPECT: sqli
  return result.rows;
}

export const readTemplate = (name: string) => fs.promises.readFile(path.join("templates", name), "utf8"); // EXPECT: path

import fs from "fs";
import path from "path";
