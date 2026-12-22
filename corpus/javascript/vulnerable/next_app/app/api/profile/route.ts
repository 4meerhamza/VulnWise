import { auth } from "@/lib/auth";
import { prisma } from "@/lib/db";

export async function PATCH(request: Request) {
  const session = await auth();
  const data = await request.json();
  await prisma.user.update({ where: { email: session.user.email }, data }); // EXPECT: mass
  return Response.json({ ok: true });
}

export async function DELETE(request: Request) {
  const session = await auth();
  if (!session) return new Response("no", { status: 401 });
  const { id } = await request.json();
  await prisma.invoice.delete({ where: { id } }); // EXPECT: idor
  return Response.json({ ok: true });
}
