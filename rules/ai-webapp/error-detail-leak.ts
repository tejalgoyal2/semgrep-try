import { NextResponse } from "next/server";

export async function GET() {
  try {
    return NextResponse.json(await load());
  } catch (err) {
    // ruleid: error-detail-leak
    return NextResponse.json({ error: err.message }, { status: 500 });
  }
}

app.get("/x", async (req, res) => {
  try {
    res.json(await load());
  } catch (e) {
    // ruleid: error-detail-leak
    res.status(500).json({ error: e.stack });
  }
});

export async function POST() {
  try {
    return NextResponse.json(await load());
  } catch (err) {
    console.error(err);
    // ok: error-detail-leak
    return NextResponse.json({ error: "Something went wrong" }, { status: 500 });
  }
}
