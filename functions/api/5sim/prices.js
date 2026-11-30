
const FIREBASE_API_KEY = "AIzaSyAhF6gcjPMqaHA5d1ZlKbaJdDBXOqGPlrg";
const ADMIN_UID = "UoEjCy99gbQKkGob59vGi3CunZi1";

export async function onRequest({ request, env }) {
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
    return respond({ error: "5SIM secret is not configured." }, 503);
  }

  const authHeader = request.headers.get("Authorization") || "";
  const idToken = authHeader.startsWith("Bearer ")
    ? authHeader.slice(7).trim()
    : "";

  if (!idToken) {
    return respond({ error: "Authentication required." }, 401);
  }

  try {
    const verification = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${FIREBASE_API_KEY}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ idToken })
      }
    );

    if (!verification.ok) {
      return respond({ error: "Invalid admin session." }, 401);
    }

    const authData = await verification.json();

    if (authData.users?.[0]?.localId !== ADMIN_UID) {
      return respond({ error: "Administrator access denied." }, 403);
    }

    const url = new URL(request.url);
    const country = url.searchParams.get("country");
    const product = url.searchParams.get("product");

    const apiUrl = new URL("https://5sim.net/v1/guest/prices");

    if (country) apiUrl.searchParams.set("country", country);
    if (product) apiUrl.searchParams.set("product", product);

    const supplier = await fetch(apiUrl.toString(), {
      headers: { "Accept": "application/json" }
    });

    if (!supplier.ok) {
      return respond({
        error: "Unable to retrieve 5SIM supplier prices.",
        supplierStatus: supplier.status
      }, 502);
    }

    return respond({
      success: true,
      prices: await supplier.json()
    });

  } catch {
    return respond({
      error: "5SIM pricing service is temporarily unavailable."
    }, 502);
  }
}
