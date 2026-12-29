import assert from "node:assert/strict";
import { File } from "node:buffer";
import worker from "./worker.js";

const encoder = new TextEncoder();
const b64url = (value) => Buffer.from(value).toString("base64url");
const sha256Hex = async (value) => Buffer.from(await crypto.subtle.digest("SHA-256", value)).toString("hex");

function makeBucket() {
  const objects = new Map();
  return {
    objects,
    async get(key) {
      const value = objects.get(key);
      if (value === undefined) return null;
      if (typeof value === "string") return { async text() { return value; }, async json() { return JSON.parse(value); } };
      return { async arrayBuffer() { return value.slice().buffer; }, async text() { return new TextDecoder().decode(value); } };
    },
    async put(key, value) {
      objects.set(key, typeof value === "string" ? value : new Uint8Array(value).slice());
    },
    async delete(key) { objects.delete(key); },
  };
}

const bucket = makeBucket();
const env = {
  ADMIN_TOKEN: "admin-test-token-only",
  PATCHES_BUCKET: bucket,
  SESSION_STATE_KEY: { async get() { return b64url(new Uint8Array(32).fill(0x58)); } },
  LICENSE_API: {
    async fetch(serviceRequest) {
      assert.equal(serviceRequest.redirect, "manual");
      return globalThis.fetch(serviceRequest.url, {
        method: serviceRequest.method,
        headers: serviceRequest.headers,
        body: await serviceRequest.clone().text(),
        redirect: serviceRequest.redirect,
      });
    },
  },
};
const adminHeaders = { Authorization: `Bearer ${env.ADMIN_TOKEN}` };
const originalFetch = globalThis.fetch;
let callsToLicense = 0;
globalThis.fetch = async (url, options) => {
  callsToLicense++;
  assert.equal(String(url), "https://gh777-license-api.marcelamartinszx12.workers.dev/api/keys/validate");
  assert.equal(options.method, "POST");
  const body = JSON.parse(options.body);
  assert.equal(body.key, "integration-license-only");
  assert.equal(body.deviceId, "0123456789abcdef0123456789abcdef");
  return new Response(JSON.stringify({ success: true, active: true, status: "active" }), { status: 200 });
};

try {
  const packageBytes = new Uint8Array([0x31, 0x30, 0x35, 0x02, 0x03]);
  const iconBytes = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10, 0]);
  const form = new FormData();
  form.set("name", "Protected test package");
  form.set("feature", "avatar");
  form.set("game", "ff_max");
  form.set("packageFormatVersion", "3");
  form.set("isPasswordProtected", "true");
  form.set("packagePassword", "integration-password-only");
  form.set("file", new File([packageBytes], "protected-fixture.3106", { type: "application/octet-stream" }));
  form.set("iconFile", new File([iconBytes], "patch-icon.png", { type: "image/png" }));

  const uploadResponse = await worker.fetch(new Request("https://catalog.test/admin/api/items", {
    method: "POST", headers: adminHeaders, body: form,
  }), env);
  assert.equal(uploadResponse.status, 201);
  const uploaded = await uploadResponse.json();
  assert.equal(uploaded.item.game, "ff_max");
  assert.equal(uploaded.item.packageFormatVersion, 3);
  assert.equal(uploaded.item.isPasswordProtected, true);

  const catalogData = JSON.parse(bucket.objects.get("config/catalog.json"));
  const storedItem = catalogData.items[0];
  assert.equal(storedItem.game, "ff_max");
  assert.equal(storedItem.packageFormatVersion, 3);
  assert.equal(storedItem.isPasswordProtected, true);
  assert.equal(storedItem.secureTransportVersion, 2);
  assert.equal(storedItem.packagePassword, "integration-password-only");
  assert.equal(storedItem.packageSha256, await sha256Hex(packageBytes));
  assert.equal(storedItem.iconR2Key, `icons/${storedItem.id}/patch-icon.png`);
  assert.equal(storedItem.iconContentType, "image/png");
  assert.deepEqual(bucket.objects.get(storedItem.iconR2Key), iconBytes);

  const adminListResponse = await worker.fetch(new Request("https://catalog.test/admin/api/items", { headers: adminHeaders }), env);
  assert.equal(adminListResponse.status, 200);
  const adminList = await adminListResponse.json();
  assert.equal(adminList.items[0].game, "ff_max");
  assert.equal(adminList.items[0].isPasswordProtected, true);
  assert.equal(adminList.items[0].hasIcon, true);
  assert.equal("iconR2Key" in adminList.items[0], false, "admin list must not expose internal icon storage key");
  assert.equal("packagePassword" in adminList.items[0], false, "admin list must not return package password");

  const privateCatalogResponse = await worker.fetch(new Request("https://catalog.test/api/mobile/catalog", {
    headers: {
      Authorization: "Bearer integration-license-only",
      "X-PatchHub-Device-Id": "0123456789abcdef0123456789abcdef",
    },
  }), env);
  assert.equal(privateCatalogResponse.status, 200, "secure route must intercept the legacy catalog path");
  const privateCatalog = await privateCatalogResponse.json();
  assert.equal(privateCatalog.patches.length, 1);
  assert.equal(privateCatalog.patches[0].game, "ff_max");
  assert.equal(privateCatalog.patches[0].packageFormatVersion, 3);
  assert.equal(privateCatalog.patches[0].secureTransportVersion, 2);
  assert.match(privateCatalog.patches[0].iconURL, /^https:\/\/catalog\.test\/api\/mobile\/icons\//);
  assert.equal("iconR2Key" in privateCatalog.patches[0], false);
  assert.equal("packagePassword" in privateCatalog.patches[0], false);
  assert.equal(callsToLicense, 1, "private catalog must revalidate the license");

  const iconResponse = await worker.fetch(new Request(privateCatalog.patches[0].iconURL), env);
  assert.equal(iconResponse.status, 200, "authorized icon ticket must serve the uploaded photo");
  assert.equal(iconResponse.headers.get("content-type"), "image/png");
  assert.deepEqual(new Uint8Array(await iconResponse.arrayBuffer()), iconBytes);
  const iconWithoutTicket = await worker.fetch(new Request(`https://catalog.test/api/mobile/icons/${storedItem.id}`), env);
  assert.equal(iconWithoutTicket.status, 401, "icon must not be publicly accessible without a ticket");

  const publicDownload = await worker.fetch(new Request(`https://catalog.test/patches/${storedItem.id}`, { method: "GET" }), env);
  assert.equal(publicDownload.status, 404, "secure module must block the legacy public download before the old handler");
  console.log("PASS: uploader stores supported game, format, password-protection flag and internal password metadata");
  console.log("PASS: admin list and authorized catalog omit the package password");
  console.log("PASS: per-patch photo upload, temporary icon ticket and protected image serving");
  console.log("PASS: secure module intercepts catalog and blocks legacy public download before main handler");
} finally {
  globalThis.fetch = originalFetch;
}
