const FIREBASE_PROJECT_ID = "gentle-acct-store";
const FIREBASE_WEB_API_KEY = "AIzaSyAhF6gcjPMqaHA5d1ZlKbaJdDBXOqGPlrg";
const ADMIN_UID = "UoEjCy99gbQKkGob59vGi3CunZi1";
const FIVE_SIM_BASE = "https://5sim.net";

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store, max-age=0",
      "x-content-type-options": "nosniff",
      "vary": "Authorization"
    }
  });
}

async function verifyAdmin(request) {
  const header = request.headers.get("Authorization") || "";
  const match = header.match(/^Bearer\s+(.+)$/i);
  if (!match) throw Object.assign(new Error("Missing Firebase sign-in token."), { status: 401 });

  // Firebase's accounts:lookup endpoint validates the ID token signature,
  // issuer, audience and expiry. Never trust a decoded JWT by itself.
  const lookup = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${FIREBASE_WEB_API_KEY}`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ idToken: match[1] })
    }
  );
  if (!lookup.ok) throw Object.assign(new Error("Firebase session is invalid or expired. Sign in again."), { status: 401 });
  const result = await lookup.json();
  const user = result.users && result.users[0];
  if (!user || user.localId !== ADMIN_UID) {
    throw Object.assign(new Error("This Firebase account is not authorised for 5SIM administration."), { status: 403 });
  }
  return user;
}

function safePath(path) {
  if (typeof path !== "string" || !path.startsWith("/v1/") || path.includes("..") || path.includes("\\")) {
    throw Object.assign(new Error("Invalid 5SIM API path."), { status: 400 });
  }
  return path;
}

export async function fiveSimHandler(context, pathBuilder) {
  const { request, env } = context;
  if (request.method !== "GET") return json({ ok: false, error: "This endpoint is read-only." }, 405);
  try {
    await verifyAdmin(request);
    const apiToken = env["5SIM_API_TOKEN"];
    if (!apiToken) {
      return json({ ok: false, error: "Cloudflare secret 5SIM_API_TOKEN is missing." }, 503);
    }
    const path = safePath(pathBuilder(new URL(request.url)));
    const upstream = await fetch(FIVE_SIM_BASE + path, {
      method: "GET",
      headers: {
        "Authorization": "Bearer " + apiToken,
        "Accept": "application/json",
        "User-Agent": "GentleLogs-5SIM-Admin/1.0"
      }
    });
    const raw = await upstream.text();
    let payload;
    try { payload = raw ? JSON.parse(raw) : null; }
    catch {
      return json({
        ok: false,
        error: `5SIM returned non-JSON data (HTTP ${upstream.status}).`,
        upstreamStatus: upstream.status,
        upstreamContentType: upstream.headers.get("content-type") || "unknown"
      }, upstream.ok ? 502 : upstream.status);
    }
    if (!upstream.ok) {
      const message = payload && (payload.message || payload.error || payload.detail);
      return json({ ok: false, error: message || `5SIM request failed (HTTP ${upstream.status}).`, upstreamStatus: upstream.status }, upstream.status);
    }
    return json({ ok: true, data: payload, upstreamStatus: upstream.status });
  } catch (error) {
    const status = Number(error && error.status) || 500;
    return json({ ok: false, error: error && error.message ? error.message : "5SIM service error." }, status);
  }
}

export function requiredSegment(value, label) {
  const clean = String(value || "").trim();
  if (!clean || clean.length > 80 || !/^[a-zA-Z0-9_-]+$/.test(clean)) {
    throw Object.assign(new Error(`Enter a valid ${label}.`), { status: 400 });
  }
  return encodeURIComponent(clean);
}
