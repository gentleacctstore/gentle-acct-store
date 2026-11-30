import { fiveSimHandler } from "./_shared.js";
export async function onRequest(context) {
  return fiveSimHandler(context, () => "/v1/guest/countries");
}
