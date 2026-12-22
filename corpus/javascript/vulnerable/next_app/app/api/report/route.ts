import { exec } from "node:child_process";
import { promisify } from "node:util";
import { readTemplate } from "../../../lib/orders";

const run = promisify(exec);

export async function POST(req: Request) {
  const { month, template } = await req.json();
  await readTemplate(template);
  const { stdout } = await run(`make-report --month ${month}`); // EXPECT: cmdi
  return new Response(`<h1>Report for ${month}</h1><pre>${stdout}</pre>`, { // EXPECT: xss
    headers: { "Content-Type": "text/html" },
  });
}
