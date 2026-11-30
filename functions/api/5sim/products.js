
const FIREBASE_API_KEY = "AIzaSyAhF6gcjPMqaHA5d1ZlKbaJdDBXOqGPlrg";
const ADMIN_UID = "UoEjCy99gbQKkGob59vGi3CunZi1";

export async function onRequest({ request }) {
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

  const authorization = request.headers.get("Authorization") || "";
  const idToken = authorization.startsWith("Bearer ")
    ? authorization.slice(7).trim()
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
    const operator = url.searchParams.get("operator") || "any";

    if (!country || !/^[a-zA-Z0-9_-]{2,40}$/.test(country)) {
      return respond({ error: "A valid country is required." }, 400);
    }

    if (!/^[a-zA-Z0-9_-]{1,40}$/.test(operator)) {
      return respond({ error: "Invalid operator." }, 400);
    }

    const supplierUrl =
      `https://5sim.net/v1/guest/products/${encodeURIComponent(country)}/${encodeURIComponent(operator)}`;

    const supplier = await fetch(supplierUrl, {
      headers: { "Accept": "application/json" }
    });

    if (!supplier.ok) {
      return respond({
        error: "Unable to retrieve the product catalogue.",
        supplierStatus: supplier.status
      }, 502);
    }

    return respond({
      success: true,
      country,
      operator,
      products: await supplier.json()
    });

  } catch {
    return respond({
      error: "5SIM product catalogue is temporarily unavailable."
    }, 502);
  }
}
