import DOMPurify from "isomorphic-dompurify";
import { createClient } from "@/lib/supabase";
import { RichText } from "@/components/rich-text";

export default async function Page({ searchParams }: { searchParams: Promise<{ q?: string }> }) {
  const { q = "" } = await searchParams;
  const supabase = createClient();
  const { data } = await supabase.from("products").select().ilike("name", `%${q}%`);
  return (
    <main>
      <h1>Results for {q}</h1>
      <RichText html={DOMPurify.sanitize(`<b>${q}</b>`)} />
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify({ name: "Shop" }) }} />
      <p>{data?.length}</p>
    </main>
  );
}
