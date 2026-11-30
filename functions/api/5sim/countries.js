
export async function onRequest(context) {
  const { request } = context;

  const headers = {
    "Content-Type": "application/json",
    "Cache-Control": "public, max-age=300",
    "Access-Control-Allow-Origin": "https://gentlelogs.store"
  };

  const respond = (data, status = 200) =>
    new Response(JSON.stringify(data), { status, headers });

  if (request.method !== "GET") {
    return respond({ error: "Method not allowed" }, 405);
  }

  try {
    const response = await fetch(
      "https://5sim.net/v1/guest/countries",
      {
        headers: { "Accept": "application/json" }
      }
    );

    if (!response.ok) {
      return respond({
        error: "Unable to retrieve countries from 5SIM."
      }, 502);
    }

    const countries = await response.json();

    return respond({
      success: true,
      countries
    });

  } catch (error) {
    return respond({
      error: "Countries service is temporarily unavailable."
    }, 502);
  }
}
