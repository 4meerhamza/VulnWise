"use server";

import { sql } from "drizzle-orm";
import { auth } from "@/lib/auth";
import { db } from "@/lib/db";

export async function removeNote(id: string) {
  const session = await auth();
  if (!session) throw new Error("Unauthorized");
  await db.execute(sql`DELETE FROM notes WHERE id = ${id} AND user_id = ${session.user.id}`);
}
