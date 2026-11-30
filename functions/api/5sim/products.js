import { fiveSimHandler, requiredSegment } from "./_shared.js";
export async function onRequest(context) {
  return fiveSimHandler(context, url => {
    const country = requiredSegment(url.searchParams.get("country"), "country code");
    const operator = requiredSegment(url.searchParams.get("operator") || "any", "operator");
    return `/v1/guest/products/${country}/${operator}`;
  });
}
