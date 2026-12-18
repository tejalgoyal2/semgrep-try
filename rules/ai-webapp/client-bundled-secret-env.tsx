import { createClient } from "@supabase/supabase-js";

// ruleid: client-bundled-secret-env
const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!);

// ruleid: client-bundled-secret-env
const openaiKey = import.meta.env.VITE_OPENAI_API_KEY;

// ok: client-bundled-secret-env
const anon = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);

// ok: client-bundled-secret-env
const serverOnly = process.env.SUPABASE_SERVICE_ROLE_KEY;
