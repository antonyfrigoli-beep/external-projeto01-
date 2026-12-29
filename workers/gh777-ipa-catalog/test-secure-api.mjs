import assert from "node:assert/strict";
import { handleSecureApi } from "./secure-api.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const b64url = (value) => Buffer.from(value).toString("base64url");
const fromB64url = (value) => new Uint8Array(Buffer.from(value, "base64url"));
const digestHex = async (value) => Buffer.from(await crypto.subtle.digest("SHA-256", value)).toString("hex");

class MockStatement {
  constructor(database, sql) { this.database = database; this.sql = sql; this.params = []; }
  bind(...params) { this.params = params; return this; }
  async first() {
    const p = this.params;
    if (this.sql.startsWith("SELECT * FROM sessions")) {
      const row = this.database.sessions.get(p[0]);
      if (!row || row.token_hash !== p[1] || row.device_hash !== p[2] || row.license_hash !== p[3] || row.expires_at <= p[4]) return null;
      return { ...row };
    }
    if (this.sql.startsWith("UPDATE tickets SET used_at")) {
      const [usedAt, ticketHash, sessionID, patchID, now] = p;
      const row = this.database.tickets.get(ticketHash);
      if (!row || row.session_id !== sessionID || row.patch_id !== patchID || row.used_at !== null || row.expires_at <= now) return null;
      row.used_at = usedAt;
      const { client_nonce, package_size, package_sha256, package_format_version, password_protected, nonce, ciphertext_sha256 } = row;
      return { client_nonce, package_size, package_sha256, package_format_version, password_protected, nonce, ciphertext_sha256 };
    }
    throw new Error(`Unexpected .first() query: ${this.sql}`);
  }
  async run() {
    const p = this.params;
    if (this.sql.startsWith("INSERT INTO sessions")) {
      const [session_id, token_hash, license_hash, device_hash, client_nonce, key_nonce, key_cipher, created_at, expires_at] = p;
      if ([...this.database.sessions.values()].some((row) => row.client_nonce === client_nonce)) throw new Error("duplicate session nonce");
      this.database.sessions.set(session_id, { session_id, token_hash, license_hash, device_hash, client_nonce, key_nonce, key_cipher, created_at, expires_at });
      return { success: true };
    }
    if (this.sql.startsWith("INSERT INTO tickets")) {
      const [ticket_hash, session_id, patch_id, client_nonce, expires_at, created_at, package_size, package_sha256, package_format_version, password_protected, nonce, ciphertext_sha256] = p;
      if ([...this.database.tickets.values()].some((row) => row.session_id === session_id && row.client_nonce === client_nonce)) throw new Error("duplicate manifest nonce");
      this.database.tickets.set(ticket_hash, { ticket_hash, session_id, patch_id, client_nonce, expires_at, created_at, package_size, package_sha256, package_format_version, password_protected, nonce, ciphertext_sha256, used_at: null });
      return { success: true };
    }
    if (this.sql.startsWith("DELETE FROM tickets")) {
      const [now, sessionExpiry] = p;
      for (const [hash, row] of this.database.tickets) {
        const session = this.database.sessions.get(row.session_id);
        if (row.expires_at <= now || (session && session.expires_at <= sessionExpiry)) this.database.tickets.delete(hash);
      }
      return { success: true };
    }
    if (this.sql.startsWith("DELETE FROM sessions")) {
      const [now] = p;
      for (const [id, row] of this.database.sessions) if (row.expires_at <= now) this.database.sessions.delete(id);
      return { success: true };
    }
    throw new Error(`Unexpected .run() query: ${this.sql}`);
  }
}

class MockDatabase {
  sessions = new Map();
  tickets = new Map();
  prepare(sql) { return new MockStatement(this, sql); }
}

function request(url, method, body, extraHeaders = {}) {
  return new Request(url, {
    method,
    headers: { Accept: "application/json", ...(body ? { "Content-Type": "application/json" } : {}), ...extraHeaders },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
}

async function main() {
  const signingPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const signingPrivate = new Uint8Array(await crypto.subtle.exportKey("pkcs8", signingPair.privateKey));
  const signingPublic = await crypto.subtle.exportKey("raw", signingPair.publicKey);
  const stateKey = crypto.getRandomValues(new Uint8Array(32));
  const devicePair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const devicePublic = new Uint8Array(await crypto.subtle.exportKey("raw", devicePair.publicKey));
  const deviceID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const licenseKey = "TEST-ONLY-LICENSE-NOT-A-REAL-SECRET";
  const packageBytes = encoder.encode("mock .3105 bytes used only for the local protocol test");
  const iconBytes = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10, 0]);
  const packageHash = await digestHex(packageBytes);
  const catalogItem = {
    id: "unit-test-patch",
    name: "Unit test patch",
    feature: "cache",
    packageFilename: "unit-test.3105",
    r2Key: "patches/unit-test-patch/unit-test.3105",
    iconR2Key: "icons/unit-test-patch/icon.png",
    iconContentType: "image/png",
    packageSize: packageBytes.length,
    packageSha256: packageHash,
    game: "ff_max",
    packageFormatVersion: 2,
    isPasswordProtected: false,
    secureTransportVersion: 2,
  };
  const db = new MockDatabase();
  const env = {
    PATCHHUB_ED25519_PKCS8: { async get() { return b64url(signingPrivate); } },
    SESSION_STATE_KEY: { async get() { return b64url(stateKey); } },
    DB: db,
    PATCHES_BUCKET: {
      async get(key) {
        if (key === "config/catalog.json") return { async json() { return { items: [catalogItem] }; } };
        if (key === catalogItem.r2Key) return { async arrayBuffer() { return packageBytes.buffer.slice(packageBytes.byteOffset, packageBytes.byteOffset + packageBytes.byteLength); } };
        if (key === catalogItem.iconR2Key) return { async arrayBuffer() { return iconBytes.buffer.slice(iconBytes.byteOffset, iconBytes.byteOffset + iconBytes.byteLength); } };
        return null;
      },
    },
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

  const originalFetch = globalThis.fetch;
  let licenseFetchMode = "active";
  globalThis.fetch = async (url, options) => {
    assert.equal(String(url), "https://gh777-license-api.marcelamartinszx12.workers.dev/api/keys/validate");
    assert.equal(options.method, "POST");
    const payload = JSON.parse(options.body);
    assert.equal(payload.key, licenseKey);
    assert.equal(payload.deviceId, deviceID);
    if (licenseFetchMode === "network-error") throw new Error("upstream unavailable");
    if (licenseFetchMode === "upstream-http-error") return new Response("unavailable", { status: 503 });
    if (licenseFetchMode === "malformed-json") return new Response("not-json", { status: 200 });
    const responses = {
      active: { success: true, active: true, status: "active" },
      revoked: { success: false, valid: false, active: false, status: "revoked", errorCode: "REVOKED" },
      paused: { success: false, valid: false, active: false, status: "paused", errorCode: "SERVICE_PAUSED" },
      unrecognized: { success: false, active: false, status: "unknown" },
    };
    return new Response(JSON.stringify(responses[licenseFetchMode]), { status: 200 });
  };

  try {
    const baseHeaders = { Authorization: `Bearer ${licenseKey}`, "X-PatchHub-Device-Id": deviceID };
    const catalogResponse = await handleSecureApi(request("https://catalog.test/api/mobile/catalog", "GET", null, baseHeaders), env);
    assert.equal(catalogResponse.status, 200);
    const catalog = await catalogResponse.json();
    assert.equal(catalog.patches.length, 1);
    assert.equal(catalog.patches[0].game, "ff_max");
    assert.deepEqual(catalog.enabledGames, ["ff_max"]);
    assert.equal(catalog.patches[0].secureTransportVersion, 2);
    assert.equal("packagePassword" in catalog.patches[0], false);
    assert.match(catalog.patches[0].iconURL, /^https:\/\/catalog\.test\/api\/mobile\/icons\/unit-test-patch\?ticket=/);
    assert.equal("iconR2Key" in catalog.patches[0], false);

    const iconResponse = await handleSecureApi(new Request(catalog.patches[0].iconURL), env);
    assert.equal(iconResponse.status, 200);
    assert.equal(iconResponse.headers.get("content-type"), "image/png");
    assert.deepEqual(new Uint8Array(await iconResponse.arrayBuffer()), iconBytes);
    const iconWithoutTicket = await handleSecureApi(new Request("https://catalog.test/api/mobile/icons/unit-test-patch"), env);
    assert.equal(iconWithoutTicket.status, 401);
    const iconWithInvalidTicket = await handleSecureApi(new Request("https://catalog.test/api/mobile/icons/unit-test-patch?ticket=invalid"), env);
    assert.equal(iconWithInvalidTicket.status, 401);

    const clientNonce = b64url(crypto.getRandomValues(new Uint8Array(32)));
    const sessionResponse = await handleSecureApi(
      request("https://catalog.test/api/mobile/session", "POST", {
        devicePublicKey: b64url(devicePublic),
        clientNonce,
      }, baseHeaders),
      env
    );
    assert.equal(sessionResponse.status, 200);
    const sessionEnvelope = await sessionResponse.json();
    const sessionPayloadBytes = fromB64url(sessionEnvelope.payload);
    assert.equal(await crypto.subtle.verify("Ed25519", signingPair.publicKey, fromB64url(sessionEnvelope.signature), sessionPayloadBytes), true);
    const sessionPayload = JSON.parse(decoder.decode(sessionPayloadBytes));
    assert.equal(sessionPayload.keyId, "patchhub-ed25519-v1");
    assert.equal(sessionPayload.deviceIdHash, await digestHex(encoder.encode(deviceID)));

    const serverPublic = await crypto.subtle.importKey("raw", fromB64url(sessionPayload.ephemeralPublicKey), { name: "ECDH", namedCurve: "P-256" }, false, []);
    const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: serverPublic }, devicePair.privateKey, 256);
    const hkdfInput = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    const wrappingKey = await crypto.subtle.deriveKey({
      name: "HKDF",
      hash: "SHA-256",
      salt: fromB64url(sessionPayload.serverNonce),
      info: encoder.encode(`PatchHub/session/v1|${sessionPayload.sessionId}|${deviceID}|${clientNonce}`),
    }, hkdfInput, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    const wrap = new Uint8Array([...fromB64url(sessionPayload.wrappedSessionKey), ...fromB64url(sessionPayload.wrapTag)]);
    const sessionKey = new Uint8Array(await crypto.subtle.decrypt({
      name: "AES-GCM",
      iv: fromB64url(sessionPayload.wrapNonce),
      additionalData: encoder.encode(`PatchHub/session-key/v1|${sessionPayload.sessionId}|${deviceID}|${clientNonce}|${sessionPayload.serverNonce}|${sessionPayload.expiresAt}`),
    }, wrappingKey, wrap));
    assert.equal(sessionKey.length, 32);

    const secureHeaders = {
      ...baseHeaders,
      "X-PatchHub-Session-Id": sessionPayload.sessionId,
      "X-PatchHub-Session-Token": sessionPayload.sessionToken,
    };
    const manifestNonce = b64url(crypto.getRandomValues(new Uint8Array(32)));
    const manifestResponse = await handleSecureApi(
      request("https://catalog.test/api/mobile/patches/unit-test-patch/manifest", "POST", { clientNonce: manifestNonce }, secureHeaders),
      env
    );
    assert.equal(manifestResponse.status, 200);
    const manifestEnvelope = await manifestResponse.json();
    const manifestBytes = fromB64url(manifestEnvelope.payload);
    assert.equal(await crypto.subtle.verify("Ed25519", signingPair.publicKey, fromB64url(manifestEnvelope.signature), manifestBytes), true);
    const manifest = JSON.parse(decoder.decode(manifestBytes));
    assert.equal(manifest.packageSha256, packageHash);
    assert.equal(manifest.ciphertextSize, packageBytes.length + 16);
    assert.equal(manifest.clientNonce, manifestNonce);
    assert.equal(manifest.isPasswordProtected, false);

    const downloadResponse = await handleSecureApi(
      request("https://catalog.test/api/mobile/patches/unit-test-patch/download", "GET", null, {
        ...secureHeaders,
        "X-PatchHub-Download-Ticket": manifest.ticketToken,
      }),
      env
    );
    assert.equal(downloadResponse.status, 200);
    const ciphertext = new Uint8Array(await downloadResponse.arrayBuffer());
    assert.equal(await digestHex(ciphertext), manifest.ciphertextSha256);
    const decrypted = await crypto.subtle.decrypt({
      name: "AES-GCM",
      iv: fromB64url(manifest.nonce),
      additionalData: encoder.encode(manifest.aad),
    }, await crypto.subtle.importKey("raw", sessionKey, "AES-GCM", false, ["decrypt"]), ciphertext);
    assert.equal(decoder.decode(decrypted), decoder.decode(packageBytes));

    const replayResponse = await handleSecureApi(
      request("https://catalog.test/api/mobile/patches/unit-test-patch/download", "GET", null, {
        ...secureHeaders,
        "X-PatchHub-Download-Ticket": manifest.ticketToken,
      }),
      env
    );
    assert.equal(replayResponse.status, 401, "ticket reuse must be rejected");

    catalogItem.isPasswordProtected = true;
    catalogItem.packagePassword = "test-only-package-password";
    const protectedCatalogResponse = await handleSecureApi(request("https://catalog.test/api/mobile/catalog", "GET", null, baseHeaders), env);
    const protectedCatalog = await protectedCatalogResponse.json();
    assert.equal(protectedCatalog.patches[0].isPasswordProtected, true);
    assert.equal("packagePassword" in protectedCatalog.patches[0], false, "catalog must not expose package password");

    const protectedNonce = b64url(crypto.getRandomValues(new Uint8Array(32)));
    const protectedManifestResponse = await handleSecureApi(
      request("https://catalog.test/api/mobile/patches/unit-test-patch/manifest", "POST", { clientNonce: protectedNonce }, secureHeaders),
      env
    );
    assert.equal(protectedManifestResponse.status, 200);
    const protectedEnvelope = await protectedManifestResponse.json();
    const protectedManifestBytes = fromB64url(protectedEnvelope.payload);
    assert.equal(await crypto.subtle.verify("Ed25519", signingPair.publicKey, fromB64url(protectedEnvelope.signature), protectedManifestBytes), true);
    const protectedManifest = JSON.parse(decoder.decode(protectedManifestBytes));
    assert.equal(protectedManifest.isPasswordProtected, true);
    assert.ok(protectedManifest.encryptedPassword);
    const encryptedPassword = new Uint8Array([
      ...fromB64url(protectedManifest.encryptedPassword.ciphertext),
      ...fromB64url(protectedManifest.encryptedPassword.tag),
    ]);
    const decryptedPassword = await crypto.subtle.decrypt({
      name: "AES-GCM",
      iv: fromB64url(protectedManifest.encryptedPassword.nonce),
      additionalData: encoder.encode(`PatchHub/password/v1|unit-test-patch|${sessionPayload.sessionId}|${protectedNonce}`),
    }, await crypto.subtle.importKey("raw", sessionKey, "AES-GCM", false, ["decrypt"]), encryptedPassword);
    assert.equal(decoder.decode(decryptedPassword), "test-only-package-password");
    const protectedDownload = await handleSecureApi(
      request("https://catalog.test/api/mobile/patches/unit-test-patch/download", "GET", null, {
        ...secureHeaders,
        "X-PatchHub-Download-Ticket": protectedManifest.ticketToken,
      }),
      env
    );
    assert.equal(protectedDownload.status, 200);

    const publicDownload = await handleSecureApi(request("https://catalog.test/patches/unit-test-patch", "GET"), env);
    assert.equal(publicDownload.status, 404, "legacy public path must be blocked by the secure router");

    licenseFetchMode = "revoked";
    const revokedResponse = await handleSecureApi(request("https://catalog.test/api/mobile/catalog", "GET", null, baseHeaders), env);
    assert.equal(revokedResponse.status, 401, "license revocation must stop catalog access");

    const missingBindingResponse = await handleSecureApi(
      request("https://catalog.test/api/mobile/catalog", "GET", null, baseHeaders),
      { ...env, LICENSE_API: undefined }
    );
    assert.equal(missingBindingResponse.status, 503, "missing license service binding must fail closed as unavailable");

    for (const mode of ["network-error", "upstream-http-error", "malformed-json", "paused", "unrecognized"]) {
      licenseFetchMode = mode;
      const unavailableResponse = await handleSecureApi(request("https://catalog.test/api/mobile/catalog", "GET", null, baseHeaders), env);
      assert.equal(unavailableResponse.status, 503, `${mode} must not be misreported as an invalid license`);
    }

    console.log("PASS: catalog returns required v2 fields and both supported game selection flow and license gating");
    console.log("PASS: session envelope Ed25519 signature verifies and client-side ECDH/HKDF/AES-GCM unwrap succeeds");
    console.log("PASS: manifest signature verifies and ticketed ciphertext decrypts to the original bytes");
    console.log("PASS: protected package password is omitted from catalog and only decryptable from signed manifest ciphertext");
    console.log("PASS: one-time ticket replay and legacy public download path are rejected");
    console.log("PASS: explicit invalid/revoked license is rejected");
    console.log("PASS: license-service/network failures return 503 and do not impersonate invalid keys");
  } finally {
    globalThis.fetch = originalFetch;
  }
}

await main();
