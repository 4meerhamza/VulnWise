import { writeFile } from "fs/promises";
import { randomUUID } from "crypto";

export async function POST(request: Request) {
  const form = await request.formData();
  const file = form.get("file") as File;
  await writeFile(`public/uploads/${randomUUID()}.png`, Buffer.from(await file.arrayBuffer()));
  return Response.json({ ok: true });
}
