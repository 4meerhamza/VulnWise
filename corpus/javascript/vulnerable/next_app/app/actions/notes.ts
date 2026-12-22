"use server";

import { sql } from "drizzle-orm";
import { db } from "@/lib/db";

export async function removeNote(id: string) { // EXPECT: noauth
  await db.execute(sql.raw(`DELETE FROM notes WHERE id = '${id}'`)); // EXPECT: sqli
}

export async function addNote(formData: FormData) { // EXPECT: noauth
  const title = formData.get("title") as string;
  await db.execute(sql`INSERT INTO notes (title) VALUES (${title})`);
}
