const LICENSE_URL = "https://gh777-license-api.marcelamartinszx12.workers.dev/api/keys/validate";
const KEY_ID = "patchhub-ed25519-v1";
const PACKAGE_LIMIT = 25 * 1024 * 1024;
const CATALOG_ICON_LIMIT = 2 * 1024 * 1024;
const CATALOG_ICON_TOKEN_TTL_SECONDS = 300;
const encoder = new TextEncoder();

function b64url(value) {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromB64url(value, maxLength = 8192) {
  if (typeof value !== "string" || !value.length || value.length > maxLength || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error("Invalid base64url value");
  }
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - (normalized.length % 4)) % 4));
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  if (b64url(bytes) !== value) throw new Error("Non-canonical base64url value");
  return bytes;
}

function hex(bytes) {
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function sha256(bytes) {
  return hex(await crypto.subtle.digest("SHA-256", bytes));
}

function randomBytes(length) {
  return crypto.getRandomValues(new Uint8Array(length));
}

function privateJSON(value, status = 200) {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, private",
      Pragma: "no-cache",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

function fail(status, message) {
  return privateJSON({ error: message }, status);
}

function validPatchID(value) {
  return typeof value === "string" && /^[A-Za-z0-9._-]{1,128}$/.test(value);
}

function validDeviceID(value) {
  return typeof value === "string" && /^[A-Za-z0-9_-]{16,128}$/.test(value);
}

async function readSmallJSON(request, maximumBytes = 16 * 1024) {
  const declaredLength = Number(request.headers.get("Content-Length") || 0);
  if (declaredLength > maximumBytes) throw new Error("Request body too large");
  const text = await request.text();
  if (encoder.encode(text).length > maximumBytes) throw new Error("Request body too large");
  return JSON.parse(text);
}

const LICENSE_VALIDATION_UNAVAILABLE = Symbol("license_validation_unavailable");
const LICENSE_REJECTION_CODES = new Set(["INVALID_KEY", "INVALID_LICENSE", "REVOKED", "EXPIRED", "DEVICE_MISMATCH"]);
const LICENSE_REJECTION_STATUSES = new Set(["invalid", "revoked", "expired", "device_mismatch"]);

function isExplicitLicenseRejection(payload) {
  const status = String(payload?.status || "").toLowerCase();
  const errorCode = String(payload?.errorCode || "").toUpperCase();
  return LICENSE_REJECTION_CODES.has(errorCode) || LICENSE_REJECTION_STATUSES.has(status);
}

async function validateLicense(request, env) {
  const authorization = request.headers.get("Authorization") || "";
  const deviceID = request.headers.get("X-PatchHub-Device-Id") || "";
  if (!/^Bearer [^\s]{1,4096}$/.test(authorization) || !validDeviceID(deviceID)) return null;

  const key = authorization.slice(7);
  const licenseAPI = env?.LICENSE_API;
  if (!licenseAPI || typeof licenseAPI.fetch !== "function") return LICENSE_VALIDATION_UNAVAILABLE;

  try {
    const response = await licenseAPI.fetch(new Request(LICENSE_URL, {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({ key, deviceId: deviceID }),
      redirect: "manual",
      signal: AbortSignal.timeout(8000),
    }));
    if (!response.ok) return LICENSE_VALIDATION_UNAVAILABLE;
    let body;
    try {
      body = await response.json();
    } catch {
      return LICENSE_VALIDATION_UNAVAILABLE;
    }
    const payload = body?.result?.data?.json || body;
    if (payload?.success === true && payload?.active === true && String(payload?.status || "").toLowerCase() === "active") {
      return { deviceID, key };
    }
    if (isExplicitLicenseRejection(payload)) return null;
    return LICENSE_VALIDATION_UNAVAILABLE;
  } catch {
    return LICENSE_VALIDATION_UNAVAILABLE;
  }
}

function licenseFailureResponse(validation) {
  if (validation === LICENSE_VALIDATION_UNAVAILABLE) {
    return fail(503, "License verification unavailable");
  }
  if (!validation) return fail(401, "License rejected");
  return null;
}

async function readCatalog(env) {
  const object = await env.PATCHES_BUCKET.get("config/catalog.json");
  if (!object) throw new Error("Catalog unavailable");
  const catalog = await object.json();
  if (!catalog || !Array.isArray(catalog.items)) throw new Error("Invalid catalog");
  return catalog;
}

function isSecureCatalogItem(item) {
  return Boolean(
    item &&
      validPatchID(item.id) &&
      typeof item.name === "string" &&
      item.name.length > 0 &&
      item.name.length <= 256 &&
      ["ff_normal", "ff_max"].includes(item.game) &&
      ["cache", "avatar", "skin", "external", "holograma"].includes(item.feature) &&
      typeof item.packageFilename === "string" &&
      item.packageFilename.length > 0 &&
      item.packageFilename.length <= 255 &&
      typeof item.r2Key === "string" &&
      item.r2Key.length > 0 &&
      item.r2Key.length <= 1024 &&
      Number.isInteger(item.packageSize) &&
      item.packageSize > 0 &&
      item.packageSize <= PACKAGE_LIMIT &&
      /^[a-fA-F0-9]{64}$/.test(item.packageSha256 || "") &&
      Number.isInteger(item.packageFormatVersion) &&
      item.packageFormatVersion >= 1 &&
      item.packageFormatVersion <= 3 &&
      typeof item.isPasswordProtected === "boolean" &&
      item.secureTransportVersion === 2
  );
}

async function readBoundSecret(env, name) {
  const binding = env[name];
  if (typeof binding === "string" && binding.length > 0) return binding;
  if (binding && typeof binding.get === "function") {
    const value = await binding.get();
    if (typeof value === "string" && value.length > 0) return value;
  }
  throw new Error(`Secret binding unavailable: ${name}`);
}

async function signEnvelope(payload, env) {
  const encodedPrivateKey = await readBoundSecret(env, "PATCHHUB_ED25519_PKCS8");
  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    fromB64url(encodedPrivateKey),
    { name: "Ed25519" },
    false,
    ["sign"]
  );
  const payloadBytes = encoder.encode(JSON.stringify(payload));
  const signature = await crypto.subtle.sign("Ed25519", privateKey, payloadBytes);
  return { payload: b64url(payloadBytes), signature: b64url(signature) };
}

async function loadStateKey(env) {
  const encodedStateKey = await readBoundSecret(env, "SESSION_STATE_KEY");
  const rawKey = fromB64url(encodedStateKey, 128);
  if (rawKey.length !== 32) throw new Error("Invalid session state key");
  return crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["encrypt", "decrypt"]);
}

function isSecureCatalogIcon(item) {
  return Boolean(
    item &&
      typeof item.iconR2Key === "string" &&
      item.iconR2Key.startsWith(`icons/${item.id}/`) &&
      item.iconR2Key.length <= 1024 &&
      ["image/png", "image/jpeg", "image/webp"].includes(item.iconContentType)
  );
}

async function createCatalogIconToken(stateKey, itemID) {
  const expiresAt = Math.floor(Date.now() / 1000) + CATALOG_ICON_TOKEN_TTL_SECONDS;
  const nonce = randomBytes(12);
  const aad = encoder.encode(`PatchHub/catalog-icon/v1|${itemID}`);
  const plaintext = encoder.encode(JSON.stringify({ id: itemID, expiresAt }));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, stateKey, plaintext));
  const tokenBytes = new Uint8Array(nonce.length + ciphertext.length);
  tokenBytes.set(nonce);
  tokenBytes.set(ciphertext, nonce.length);
  return b64url(tokenBytes);
}

async function validateCatalogIconToken(stateKey, itemID, token) {
  let tokenBytes;
  try { tokenBytes = fromB64url(token, 512); }
  catch { return false; }
  if (tokenBytes.length < 29) return false;
  try {
    const nonce = tokenBytes.slice(0, 12);
    const ciphertext = tokenBytes.slice(12);
    const aad = encoder.encode(`PatchHub/catalog-icon/v1|${itemID}`);
    const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, stateKey, ciphertext);
    const claims = JSON.parse(new TextDecoder().decode(plaintext));
    const now = Math.floor(Date.now() / 1000);
    return claims?.id === itemID && Number.isInteger(claims?.expiresAt) &&
      claims.expiresAt > now && claims.expiresAt <= now + CATALOG_ICON_TOKEN_TTL_SECONDS;
  } catch {
    return false;
  }
}

async function encryptSessionState(key, sessionID, deviceHash, sessionKey) {
  const nonce = randomBytes(12);
  const aad = encoder.encode(`PatchHub/session-state/v1|${sessionID}|${deviceHash}`);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, key, sessionKey);
  return { nonce: b64url(nonce), ciphertext: b64url(ciphertext) };
}

async function decryptSessionState(key, row, sessionID, deviceHash) {
  const aad = encoder.encode(`PatchHub/session-state/v1|${sessionID}|${deviceHash}`);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromB64url(row.key_nonce), additionalData: aad },
    key,
    fromB64url(row.key_cipher)
  );
  return new Uint8Array(plaintext);
}

async function clearExpiredState(env, now) {
  await env.DB.prepare(
    "DELETE FROM tickets WHERE expires_at <= ? OR session_id IN (SELECT session_id FROM sessions WHERE expires_at <= ?)"
  ).bind(now, now).run();
  await env.DB.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(now).run();
}

async function loadSession(request, env, license) {
  const sessionID = request.headers.get("X-PatchHub-Session-Id") || "";
  const token = request.headers.get("X-PatchHub-Session-Token") || "";
  if (!/^[A-Za-z0-9-]{16,80}$/.test(sessionID)) return null;

  let tokenBytes;
  try {
    tokenBytes = fromB64url(token, 128);
  } catch {
    return null;
  }
  if (tokenBytes.length !== 32) return null;

  const now = Math.floor(Date.now() / 1000);
  const tokenHash = await sha256(tokenBytes);
  const deviceHash = await sha256(encoder.encode(license.deviceID));
  const licenseHash = await sha256(encoder.encode(license.key));
  const row = await env.DB.prepare(
    "SELECT * FROM sessions WHERE session_id = ? AND token_hash = ? AND device_hash = ? AND license_hash = ? AND expires_at > ?"
  ).bind(sessionID, tokenHash, deviceHash, licenseHash, now).first();
  if (!row) return null;

  const stateKey = await loadStateKey(env);
  const sessionKey = await decryptSessionState(stateKey, row, sessionID, deviceHash);
  if (sessionKey.length !== 32) return null;
  return { row, sessionKey, deviceHash };
}

async function issueSession(request, env, license) {
  const body = await readSmallJSON(request);
  if (!body || Object.keys(body).length !== 2 || !Object.hasOwn(body, "clientNonce") || !Object.hasOwn(body, "devicePublicKey")) {
    return fail(400, "Invalid session request");
  }

  const clientNonceBytes = fromB64url(body.clientNonce, 128);
  const clientPublicBytes = fromB64url(body.devicePublicKey, 256);
  if (clientNonceBytes.length !== 32 || clientPublicBytes.length !== 65 || clientPublicBytes[0] !== 4) {
    return fail(400, "Invalid session request");
  }

  const clientPublicKey = await crypto.subtle.importKey(
    "raw",
    clientPublicBytes,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const ephemeral = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const sharedSecret = await crypto.subtle.deriveBits({ name: "ECDH", public: clientPublicKey }, ephemeral.privateKey, 256);

  const sessionID = crypto.randomUUID();
  const sessionToken = randomBytes(32);
  const serverNonce = randomBytes(32);
  const sessionKey = randomBytes(32);
  const now = Math.floor(Date.now() / 1000);
  const expiresAt = now + 900;
  const clientNonce = body.clientNonce;
  const deviceHash = await sha256(encoder.encode(license.deviceID));
  const licenseHash = await sha256(encoder.encode(license.key));

  const hkdfInput = await crypto.subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
  const wrappingKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: serverNonce,
      info: encoder.encode(`PatchHub/session/v1|${sessionID}|${license.deviceID}|${clientNonce}`),
    },
    hkdfInput,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );
  const wrapNonce = randomBytes(12);
  const wrapAAD = encoder.encode(
    `PatchHub/session-key/v1|${sessionID}|${license.deviceID}|${clientNonce}|${b64url(serverNonce)}|${expiresAt}`
  );
  const wrapped = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: wrapNonce, additionalData: wrapAAD }, wrappingKey, sessionKey)
  );

  const ephemeralPublicKey = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey));
  const payload = {
    version: 1,
    keyId: KEY_ID,
    sessionId: sessionID,
    sessionToken: b64url(sessionToken),
    deviceIdHash: deviceHash,
    clientNonce,
    serverNonce: b64url(serverNonce),
    expiresAt,
    ephemeralPublicKey: b64url(ephemeralPublicKey),
    wrapNonce: b64url(wrapNonce),
    wrappedSessionKey: b64url(wrapped.slice(0, -16)),
    wrapTag: b64url(wrapped.slice(-16)),
  };
  const envelope = await signEnvelope(payload, env);
  const stateKey = await loadStateKey(env);
  const storedKey = await encryptSessionState(stateKey, sessionID, deviceHash, sessionKey);

  await clearExpiredState(env, now);
  await env.DB.prepare(
    "INSERT INTO sessions(session_id, token_hash, license_hash, device_hash, client_nonce, key_nonce, key_cipher, created_at, expires_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)"
  ).bind(
    sessionID,
    await sha256(sessionToken),
    licenseHash,
    deviceHash,
    clientNonce,
    storedKey.nonce,
    storedKey.ciphertext,
    now,
    expiresAt
  ).run();

  return privateJSON(envelope);
}

async function getPackageBytes(env, item) {
  const object = await env.PATCHES_BUCKET.get(item.r2Key);
  if (!object) return null;
  const bytes = new Uint8Array(await object.arrayBuffer());
  if (bytes.length !== item.packageSize || (await sha256(bytes)) !== item.packageSha256.toLowerCase()) return null;
  return bytes;
}

async function issueManifest(request, env, item, session) {
  const body = await readSmallJSON(request);
  if (!body || Object.keys(body).length !== 1 || !Object.hasOwn(body, "clientNonce")) return fail(400, "Invalid manifest request");
  const clientNonceBytes = fromB64url(body.clientNonce, 128);
  if (clientNonceBytes.length !== 32) return fail(400, "Invalid manifest request");

  const now = Math.floor(Date.now() / 1000);
  const expiresAt = Math.min(now + 300, session.row.expires_at);
  if (expiresAt <= now) return fail(401, "Session expired");

  const packageBytes = await getPackageBytes(env, item);
  if (!packageBytes) return fail(409, "Package integrity mismatch");

  const nonce = randomBytes(12);
  const aad = `PatchHub/package/v1|${item.id}|${session.row.session_id}|${body.clientNonce}`;
  const packageKey = await crypto.subtle.importKey("raw", session.sessionKey, "AES-GCM", false, ["encrypt"]);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: encoder.encode(aad) }, packageKey, packageBytes)
  );
  const ciphertextHash = await sha256(ciphertext);

  let encryptedPassword = null;
  if (item.isPasswordProtected) {
    const password = item.packagePassword;
    if (typeof password !== "string" || !password.length || encoder.encode(password).length > 4096) {
      return fail(409, "Package password unavailable");
    }
    const passwordNonce = randomBytes(12);
    const passwordAAD = encoder.encode(`PatchHub/password/v1|${item.id}|${session.row.session_id}|${body.clientNonce}`);
    const passwordCiphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: passwordNonce, additionalData: passwordAAD },
        packageKey,
        encoder.encode(password)
      )
    );
    encryptedPassword = {
      nonce: b64url(passwordNonce),
      ciphertext: b64url(passwordCiphertext.slice(0, -16)),
      tag: b64url(passwordCiphertext.slice(-16)),
    };
  }

  const ticket = randomBytes(32);
  const issuedAt = now;
  const manifest = {
    version: 1,
    keyId: KEY_ID,
    patchId: item.id,
    sessionId: session.row.session_id,
    deviceIdHash: session.deviceHash,
    clientNonce: body.clientNonce,
    issuedAt,
    expiresAt,
    ticketToken: b64url(ticket),
    packageSize: packageBytes.length,
    packageSha256: item.packageSha256.toLowerCase(),
    packageFormatVersion: item.packageFormatVersion,
    isPasswordProtected: item.isPasswordProtected,
    ciphertextSize: ciphertext.length,
    ciphertextSha256: ciphertextHash,
    nonce: b64url(nonce),
    aad,
    encryptedPassword,
  };
  const envelope = await signEnvelope(manifest, env);
  await env.DB.prepare(
    "INSERT INTO tickets(ticket_hash, session_id, patch_id, client_nonce, expires_at, created_at, package_size, package_sha256, package_format_version, password_protected, nonce, ciphertext_sha256) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
  ).bind(
    await sha256(ticket),
    session.row.session_id,
    item.id,
    body.clientNonce,
    expiresAt,
    issuedAt,
    item.packageSize,
    item.packageSha256.toLowerCase(),
    item.packageFormatVersion,
    item.isPasswordProtected ? 1 : 0,
    b64url(nonce),
    ciphertextHash
  ).run();
  return privateJSON(envelope);
}

async function consumeTicketAndDownload(request, env, item, session) {
  const rawTicket = request.headers.get("X-PatchHub-Download-Ticket") || "";
  let ticket;
  try {
    ticket = fromB64url(rawTicket, 128);
  } catch {
    return fail(400, "Invalid download ticket");
  }
  if (ticket.length !== 32) return fail(400, "Invalid download ticket");

  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare(
    "UPDATE tickets SET used_at = ? WHERE ticket_hash = ? AND session_id = ? AND patch_id = ? AND used_at IS NULL AND expires_at > ? RETURNING client_nonce, package_size, package_sha256, package_format_version, password_protected, nonce, ciphertext_sha256"
  ).bind(now, await sha256(ticket), session.row.session_id, item.id, now).first();
  if (!row) return fail(401, "Download ticket rejected");

  if (
    row.package_size !== item.packageSize ||
    row.package_sha256 !== item.packageSha256.toLowerCase() ||
    row.package_format_version !== item.packageFormatVersion ||
    row.password_protected !== (item.isPasswordProtected ? 1 : 0)
  ) {
    return fail(409, "Ticket metadata mismatch");
  }

  const packageBytes = await getPackageBytes(env, item);
  if (!packageBytes) return fail(409, "Package integrity mismatch");
  const nonce = fromB64url(row.nonce, 128);
  if (nonce.length !== 12) return fail(409, "Invalid ticket state");
  const aad = encoder.encode(`PatchHub/package/v1|${item.id}|${session.row.session_id}|${row.client_nonce}`);
  const packageKey = await crypto.subtle.importKey("raw", session.sessionKey, "AES-GCM", false, ["encrypt"]);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, packageKey, packageBytes)
  );
  if ((await sha256(ciphertext)) !== row.ciphertext_sha256) return fail(409, "Ciphertext integrity mismatch");

  return new Response(ciphertext, {
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Length": String(ciphertext.length),
      "Cache-Control": "no-store, private",
      Pragma: "no-cache",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

async function route(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  if (path === "/api/mobile/catalog" && method === "GET") {
    const license = await validateLicense(request, env);
    const licenseFailure = licenseFailureResponse(license);
    if (licenseFailure) return licenseFailure;
    try {
      const catalog = await readCatalog(env);
      const secureItems = catalog.items.filter(isSecureCatalogItem);
      const hasIcons = secureItems.some(isSecureCatalogIcon);
      const iconStateKey = hasIcons ? await loadStateKey(env) : null;
      const patches = await Promise.all(secureItems.map(async (item) => {
        const iconURL = isSecureCatalogIcon(item)
          ? (() => {
              const target = new URL(`/api/mobile/icons/${encodeURIComponent(item.id)}`, url.origin);
              return createCatalogIconToken(iconStateKey, item.id).then((ticket) => {
                target.searchParams.set("ticket", ticket);
                return target.toString();
              });
            })()
          : null;
        return {
        id: item.id,
        name: item.name,
        feature: item.feature,
        packageURL: `${url.origin}/api/mobile/patches/${encodeURIComponent(item.id)}/download`,
        ...(iconURL ? { iconURL: await iconURL } : {}),
        packageFilename: item.packageFilename,
        game: item.game || "ff_normal",
        packageSize: item.packageSize,
        packageSha256: item.packageSha256.toLowerCase(),
        packageFormatVersion: item.packageFormatVersion,
        isPasswordProtected: item.isPasswordProtected,
        secureTransportVersion: 2,
        };
      }));
      const enabledGames = Array.isArray(catalog.enabledGames) && catalog.enabledGames.length
        ? catalog.enabledGames
        : [...new Set(patches.map((patch) => patch.game))];
      return privateJSON({
        patches,
        enabledGames: enabledGames.length ? enabledGames : ["ff_normal"],
        enabledFeatures: catalog.enabledFeatures || ["cache", "avatar", "skin", "external", "holograma"],
        maintenanceEnabled: catalog.maintenanceEnabled === true,
        maintenanceMessage: catalog.maintenanceMessage || "",
        themeColor: catalog.themeColor || "#000000",
      });
    } catch {
      return fail(503, "Catalog unavailable");
    }
  }

  const iconMatch = path.match(/^\/api\/mobile\/icons\/([A-Za-z0-9._-]{1,128})$/);
  if (iconMatch && method === "GET") {
    const itemID = iconMatch[1];
    const ticket = url.searchParams.get("ticket") || "";
    if (!ticket) return fail(401, "Icon ticket required");
    try {
      const catalog = await readCatalog(env);
      const item = catalog.items.find((candidate) => candidate.id === itemID);
      if (!isSecureCatalogItem(item) || !isSecureCatalogIcon(item)) return fail(404, "Icon unavailable");
      const stateKey = await loadStateKey(env);
      if (!await validateCatalogIconToken(stateKey, itemID, ticket)) return fail(401, "Icon ticket rejected");
      const object = await env.PATCHES_BUCKET.get(item.iconR2Key);
      if (!object) return fail(404, "Icon unavailable");
      const bytes = new Uint8Array(await object.arrayBuffer());
      if (!bytes.length || bytes.length > CATALOG_ICON_LIMIT) return fail(404, "Icon unavailable");
      return new Response(bytes, {
        headers: {
          "Content-Type": item.iconContentType,
          "Content-Length": String(bytes.length),
          "Cache-Control": "private, no-store",
          Pragma: "no-cache",
          "X-Content-Type-Options": "nosniff",
        },
      });
    } catch {
      return fail(503, "Icon unavailable");
    }
  }

  if (path === "/api/mobile/session" && method === "POST") {
    const license = await validateLicense(request, env);
    const licenseFailure = licenseFailureResponse(license);
    if (licenseFailure) return licenseFailure;
    try {
      return await issueSession(request, env, license);
    } catch {
      return fail(503, "Session unavailable");
    }
  }

  const match = path.match(/^\/api\/mobile\/patches\/([A-Za-z0-9._-]{1,128})\/(manifest|download)$/);
  const expectedMethod = match?.[2] === "manifest" ? "POST" : "GET";
  if (match && method === expectedMethod) {
    const license = await validateLicense(request, env);
    const licenseFailure = licenseFailureResponse(license);
    if (licenseFailure) return licenseFailure;
    try {
      const session = await loadSession(request, env, license);
      if (!session) return fail(401, "Session rejected");
      const catalog = await readCatalog(env);
      const item = catalog.items.find((candidate) => candidate.id === match[1]);
      if (!isSecureCatalogItem(item)) return fail(404, "Patch unavailable");
      if (match[2] === "manifest") return await issueManifest(request, env, item, session);
      return await consumeTicketAndDownload(request, env, item, session);
    } catch {
      return fail(503, "Secure operation unavailable");
    }
  }

  // Do not leave the legacy public R2 download path as a downgrade route.
  if (path.startsWith("/patches/")) return fail(404, "Not found");
  return null;
}

export async function handleSecureApi(request, env) {
  try {
    return await route(request, env);
  } catch {
    return fail(500, "Secure API error");
  }
}
