const HOSTS = new Set(["api.example.com", "cdn.example.com"]);

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const target = new URL(searchParams.get("target") ?? "");
  if (!HOSTS.has(target.hostname)) return new Response("bad host", { status: 400 });
  const answer = await fetch(target);
  const user = await fetch(`${process.env.API_URL}/users/${searchParams.get("id")}`);
  const city = await fetch(`https://weather.example.com/v1?city=${searchParams.get("city")}`);
  return Response.json([answer.status, user.status, city.status]);
}
