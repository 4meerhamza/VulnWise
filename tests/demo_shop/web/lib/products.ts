import { pool } from "./db";

export async function findProducts(q: string) {
  const sql = `SELECT * FROM products WHERE name LIKE '%${q}%'`;
  const result = await pool.query(sql);
  return result.rows;
}

export async function findByCategory(category: string) {
  const result = await pool.query("SELECT * FROM products WHERE category = $1", [category]);
  return result.rows;
}
