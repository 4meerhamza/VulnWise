"use client";

import OpenAI from "openai";

const client = new OpenAI({
  apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY,
  dangerouslyAllowBrowser: true,
});

export function Assistant({ answer }: { answer: string }) {
  return <div dangerouslySetInnerHTML={{ __html: answer }} />;
}

export const ask = (text: string) => client.responses.create({ model: "gpt-5-mini", input: text });
