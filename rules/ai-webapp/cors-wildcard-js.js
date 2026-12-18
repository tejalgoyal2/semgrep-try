import cors from "cors";

// ruleid: cors-wildcard-js
app.use(cors());

// ruleid: cors-wildcard-js
app.use(cors({ origin: true, credentials: true }));

// ok: cors-wildcard-js
app.use(cors({ origin: ["https://dime.example.com"] }));

export default {
  async fetch(request) {
    // ruleid: cors-wildcard-js
    return new Response("{}", { headers: { "Access-Control-Allow-Origin": "*" } });
  },
};

const h = new Headers();
// ruleid: cors-wildcard-js
h.set("Access-Control-Allow-Origin", request.headers.get("Origin"));
// ok: cors-wildcard-js
h.set("Access-Control-Allow-Origin", "https://wiki.example.com");
