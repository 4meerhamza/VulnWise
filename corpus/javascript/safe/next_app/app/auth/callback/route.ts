import { NextRequest, NextResponse } from "next/server";

export async function GET(request: NextRequest) {
  const next = request.nextUrl.searchParams.get("next") ?? "/";
  if (!next.startsWith("/") || next.startsWith("//")) return NextResponse.redirect(new URL("/", request.url));
  const url = request.nextUrl.clone();
  url.pathname = "/login";
  if (request.cookies.get("old")) return NextResponse.redirect(url);
  return NextResponse.redirect(new URL(next, request.url));
}
