import { createClient } from "@/lib/supabase";
import { RichText } from "@/components/rich-text";

export default async function Page({ searchParams }: { searchParams: Promise<{ q?: string }> }) {
  const { q } = await searchParams;
  const supabase = createClient();
  const { data } = await supabase.from("products").select().or(`name.ilike.%${q}%,tag.eq.${q}`); // EXPECT: filter
  return (
    <main>
      <RichText html={`Results for <b>${q}</b>`} />
      <p>{data?.length}</p>
    </main>
  );
}
