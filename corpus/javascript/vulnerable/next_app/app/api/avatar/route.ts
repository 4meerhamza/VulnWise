import { writeFile } from "fs/promises";

export async function POST(request: Request) {
  const form = await request.formData();
  const file = form.get("file") as File;
  await writeFile(`public/uploads/${file.name}`, Buffer.from(await file.arrayBuffer())); // EXPECT: path
  return Response.json({ ok: true });
}
