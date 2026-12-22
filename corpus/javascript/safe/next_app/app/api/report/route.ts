import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { z } from "zod";
import { readTemplate } from "../../../lib/orders";

const run = promisify(execFile);
const Body = z.object({ month: z.number().int(), template: z.string(), kind: z.enum(["pdf", "csv"]) });

export async function POST(req: Request) {
  const { month, template, kind } = Body.parse(await req.json());
  await readTemplate(template);
  await run("make-report", ["--month", String(month)]);
  const { stdout } = await run("sh", ["-c", `convert --to ${kind} --month ${month}`]);
  return new Response(`Report for ${month}: ${stdout}`);
}
