import jwt from "jsonwebtoken";
import { cookies } from "next/headers";
import { prisma } from "@/lib/db";

export async function POST(request: Request) {
  const body = await request.json();
  const user = await prisma.user.findFirst({ where: { email: body.email, resetToken: body.token } }); // EXPECT: nosqli
  const token = jwt.sign({ id: user?.id }, process.env.JWT_SECRET || "dev-key-please"); // EXPECT: secret
  (await cookies()).set("session", token); // EXPECT: cookie
  const code = Math.floor(100000 + Math.random() * 900000);
  const resetCode = String(code); // EXPECT: random
  return Response.json({ resetCode });
}
