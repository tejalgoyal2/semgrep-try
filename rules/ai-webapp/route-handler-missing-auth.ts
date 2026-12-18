import { NextRequest, NextResponse } from "next/server";

// ruleid: route-handler-missing-auth
export async function POST(request: NextRequest) {
  const body = await request.json();
  await db.from("expenses").insert(body);
  return NextResponse.json({ ok: true });
}

// ok: route-handler-missing-auth
export async function DELETE(request: NextRequest) {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  await db.from("expenses").delete().eq("user_id", user.id);
  return NextResponse.json({ ok: true });
}

// ok: route-handler-missing-auth
export async function GET(request: NextRequest) {
  return NextResponse.json(await db.from("public_stats").select());
}

// ruleid: route-handler-missing-auth
export async function onRequestPost({ request, env }) {
  await env.DB.prepare("INSERT INTO notes (body) VALUES (?1)").bind(await request.text()).run();
  return new Response("ok");
}

// ruleid: route-handler-missing-auth
app.post("/api/users/:id/role", async (req, res) => {
  await User.update({ role: req.body.role }, { where: { id: req.params.id } });
  res.json({ ok: true });
});

// ok: route-handler-missing-auth
app.post("/api/users/:id/role", requireAdmin, async (req, res) => {
  res.json({ ok: true });
});
