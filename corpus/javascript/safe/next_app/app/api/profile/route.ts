import { auth } from "@/lib/auth";
import { prisma } from "@/lib/db";

export async function PATCH(request: Request) {
  const session = await auth();
  const { name, bio } = await request.json();
  await prisma.user.update({ where: { id: session.user.id }, data: { name, bio } });
  return Response.json({ ok: true });
}

export async function DELETE(request: Request) {
  const session = await auth();
  const { id } = await request.json();
  await prisma.invoice.deleteMany({ where: { id, userId: session.user.id } });
  return Response.json({ ok: true });
}
