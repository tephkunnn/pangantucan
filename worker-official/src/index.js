// 2027 CBMS Pangantucan HRMIS — SAFE OFFICIAL PRE-LAUNCH WORKER.
// Public routes are static only. This Worker is intentionally NOT linked to
// a Google Apps Script deployment, applicant database, or authentication API.
// The final recruitment portal requires a separately reviewed deployment.
const json = (data, status=200) => new Response(JSON.stringify(data), {
  status, headers: {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store", "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer", "x-robots-tag": "noindex, nofollow",
  },
});
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/api/health" && request.method === "GET") {
      return json({ ok: true, environment: "official-prelaunch", applicantPortalEnabled: false, databaseConnected: false, build: "prelaunch-1" });
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      return json({ ok: false, error: "Public applications are not enabled" }, 503);
    }
    if (url.pathname !== "/" && url.pathname !== "/index.html") {
      return json({ ok: false, error: "Not found" }, 404);
    }
    const asset = await env.ASSETS.fetch(new Request(new URL("/index.html", url), request));
    const headers = new Headers(asset.headers);
    headers.set("cache-control", "no-store");
    headers.set("x-content-type-options", "nosniff");
    headers.set("referrer-policy", "no-referrer");
    headers.set("x-robots-tag", "noindex, nofollow");
    headers.set("content-security-policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
    return new Response(asset.body, { status: asset.status, headers });
  }
};
