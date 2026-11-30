import { fiveSimHandler } from "./_shared.js";
export async function onRequest(context) {
  // Hosting order history only. Activation/OTP workflows are deliberately excluded.
  return fiveSimHandler(context, () => "/v1/user/orders?category=hosting");
}
