import crypto from "crypto";
import https from "https";

const dbPassword = "Summer2025!live"; // EXPECT: secret

export function resetToken(): string {
  const token = Math.random().toString(36).slice(2); // EXPECT: random
  return token;
}

export const agent = new https.Agent({ rejectUnauthorized: false }); // EXPECT: tls

export function hash(text: string) {
  return crypto.createHash("md5").update(text).digest("hex"); // EXPECT: crypto
}

export function login(res: any, id: string) {
  res.cookie("session", id); // EXPECT: cookie
}
