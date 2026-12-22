import { NextRequest, NextResponse } from "next/server";
import { findOrders } from "@/lib/orders";
import { auth } from "@/lib/auth";

export async function GET(request: NextRequest) {
  await auth();
  const params = request.nextUrl.searchParams;
  const rows = await findOrders(params.get("status") ?? "open", params.get("sort") ?? "id");
  return NextResponse.json(rows);
}
