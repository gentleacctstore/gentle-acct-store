
const FIREBASE_API_KEY = "AIzaSyAhF6gcjPMqaHA5d1ZlKbaJdDBXOqGPlrg";
const ADMIN_UID = "UoEjCy99gbQKkGob59vGi3CunZi1";

export async function onRequest(context) {
  const { request, env } = context;

  const headers = {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": "https://gentlelogs.store",
    "Vary": "Origin"
  };

  const respond = (data, status = 200) =>
    new Response(JSON.stringify(data), { status, headers });

  if (request.method !== "GET") {
    return respond({ error: "Method not allowed" }, 405);
  }

  if (!env["5SIM_API_TOKEN"]) {
    return respond({ error: "5SIM connection is not configured." }, 503);
  }

  const authorization = request.headers.get("Authorization") || "";
  const idToken = authorization.startsWith("Bearer ")
    ? authorization.slice(7).trim()
    : "";

  if (!idToken) {
    return respond({ error: "Authentication required." }, 401);
  }

  try {
    const authResponse = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${FIREBASE_API_KEY}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ idToken })
      }
    );

    if (!authResponse.ok) {
      return respond({ error: "Invalid or expired admin session." }, 401);
    }

    const authData = await authResponse.json();
    const user = authData.users?.[0];

    if (!user || user.localId !== ADMIN_UID) {
      return respond({ error: "Administrator access denied." }, 403);
    }

    const supplierResponse = await fetch(
      "https://5sim.net/v1/user/profile",
      {
        method: "GET",
        headers: {
          "Authorization": `Bearer ${env["5SIM_API_TOKEN"]}`,
          "Accept": "application/json"
        }
      }
    );

    if (!supplierResponse.ok) {
      return respond({
        error: "5SIM could not return the account profile.",
        supplierStatus: supplierResponse.status
      }, 502);
    }

    const profile = await supplierResponse.json();

    return respond({ success: true, profile });

  } catch (error) {
    return respond({ error: "Unable to connect to 5SIM." }, 502);
  }
}
