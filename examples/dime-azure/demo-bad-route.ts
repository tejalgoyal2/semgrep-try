// Demo only: paste as app/api/admin-export/route.ts on a branch, open a PR,
// and watch the required security scan block it. Three of the custom rules
// fire: client-bundled-secret-env, route-handler-missing-auth (POST with no
// session check) and error-detail-leak. Nothing here is a real key.
import { NextRequest, NextResponse } from "next/server";
import { createClient } from "@supabase/supabase-js";

const admin = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!,
);

export async function POST(request: NextRequest) {
  try {
    const { table } = await request.json();
    const { data } = await admin.from(table).select("*");
    return NextResponse.json(data);
  } catch (err) {
    return NextResponse.json({ error: err.message }, { status: 500 });
  }
}
