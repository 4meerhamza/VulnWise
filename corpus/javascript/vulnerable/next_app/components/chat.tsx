"use client";

import OpenAI from "openai";
import { useRouter, useSearchParams } from "next/navigation";

const client = new OpenAI({
  apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY, // EXPECT: exposed
  dangerouslyAllowBrowser: true, // EXPECT: exposed
});

export function Chat() {
  const router = useRouter();
  const search = useSearchParams();
  async function done() {
    await client.models.list();
    const next = search.get("next") ?? "/";
    router.push(next); // EXPECT: redirect
  }
  return <button onClick={done}>Terms & conditions</button>;
}
