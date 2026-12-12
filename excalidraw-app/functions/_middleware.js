// Password door for RJ's own Excalidraw (Cloudflare Pages Function).
// Username "rj"; the password is the Pages secret DOOR_PASSWORD (never in code).
// The app's public code files skip this door (see public/_routes.json);
// drawings are never on the server, they live in the visitor's own browser.
const enc = new TextEncoder();

async function samePassword(given, real) {
  const [a, b] = await Promise.all(
    [given, real].map((s) => crypto.subtle.digest("SHA-256", enc.encode(s))),
  );
  return crypto.subtle.timingSafeEqual(a, b);
}

function askForPassword() {
  return new Response("Password required.", {
    status: 401,
    headers: {
      "WWW-Authenticate": 'Basic realm="RJ\'s whiteboard", charset="UTF-8"',
      "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex",
    },
  });
}

export async function onRequest({ request, env, next }) {
  const real = env.DOOR_PASSWORD;
  if (!real) {
    // Fail closed: no secret configured means nobody gets in.
    return new Response("Door not configured.", { status: 503 });
  }
  const header = request.headers.get("Authorization") || "";
  if (header.startsWith("Basic ")) {
    let decoded = "";
    try {
      decoded = atob(header.slice(6));
    } catch (_) {}
    const i = decoded.indexOf(":");
    const user = i >= 0 ? decoded.slice(0, i) : "";
    const pass = i >= 0 ? decoded.slice(i + 1) : "";
    if (user === "rj" && (await samePassword(pass, real))) {
      const res = await next();
      const out = new Response(res.body, res);
      out.headers.set("X-Robots-Tag", "noindex");
      return out;
    }
    // Wrong guess: make every attempt cost a second.
    await new Promise((r) => setTimeout(r, 1000));
  }
  return askForPassword();
}
