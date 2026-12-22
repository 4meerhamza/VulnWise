import { headers } from "next/headers";

export async function GET(request: Request) {
  const target = new URL(request.url).searchParams.get("target");
  const first = await fetch(target!); // EXPECT: ssrf
  const host = (await headers()).get("x-backend");
  const second = await fetch("https://" + host + "/status"); // EXPECT: ssrf
  return Response.json({ first: first.status, second: second.status });
}
