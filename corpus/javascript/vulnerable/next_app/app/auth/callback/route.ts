import { redirect } from "next/navigation";
import { NextRequest } from "next/server";

export async function GET(request: NextRequest) {
  const next = request.nextUrl.searchParams.get("next") ?? "/";
  if (!next.startsWith("/")) return new Response("bad", { status: 400 });
  redirect(next); // EXPECT: redirect
}
