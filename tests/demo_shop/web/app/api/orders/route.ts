import { auth } from "@/lib/auth";
import { prisma } from "@/lib/db";

export async function GET(request: Request) {
  const session = await auth();
  if (!session) return new Response("Please log in", { status: 401 });
  const id = new URL(request.url).searchParams.get("id") ?? "";
  const order = await prisma.order.findUnique({ where: { id } });
  return Response.json(order);
}
