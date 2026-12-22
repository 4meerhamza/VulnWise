import { randomInt } from "crypto";
import jwt from "jsonwebtoken";
import { cookies } from "next/headers";
import { prisma } from "@/lib/db";

export async function POST(request: Request) {
  const body = await request.json();
  if (typeof body.token !== "string") return new Response("bad", { status: 400 });
  const token = body.token;
  const user = await prisma.user.findFirst({ where: { resetToken: token } });
  const session = jwt.sign({ id: user?.id }, process.env.JWT_SECRET!);
  (await cookies()).set("session", session, { httpOnly: true, secure: true, sameSite: "lax" });
  const resetCode = String(randomInt(100000, 999999));
  return Response.json({ resetCode });
}
