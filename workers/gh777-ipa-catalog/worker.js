import { handleSecureApi } from "./secure-api.js";

const CATALOG_KEY = "config/catalog.json";
const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;
const MAX_ICON_UPLOAD_BYTES = 2 * 1024 * 1024;
const FEATURES = new Set(["cache", "avatar", "skin", "external", "holograma"]);
const GAMES = new Set(["ff_normal", "ff_max"]);
const FORMATS = new Set([1, 2, 3]);

const ADMIN_HTML = `<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="robots" content="noindex,nofollow"><title>GH777 · Gerenciador do catálogo</title>
  <style>
    :root{color-scheme:dark;--bg:#10101a;--panel:#191927;--line:#313044;--text:#f4f1ff;--muted:#aaa5bf;--purple:#9a69ff;--red:#ff4e68;--green:#55d6a4}
    *{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 85% -15%,#352158 0,transparent 38%),var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
    main{max-width:960px;margin:auto;padding:36px 20px 64px}.brand{color:#d7c6ff;font-weight:700;letter-spacing:.12em;font-size:12px;text-transform:uppercase}h1{font-size:clamp(28px,5vw,42px);line-height:1.1;margin:12px 0 8px}.lead,.note,.foot{color:var(--muted)}.card{background:linear-gradient(145deg,#1d1c2d,#171722);border:1px solid var(--line);border-radius:18px;padding:22px;margin:18px 0}.card h2{margin:0 0 14px;font-size:19px}.row{display:grid;grid-template-columns:1fr 1fr;gap:14px}label{display:block;color:#d9d5e7;font-size:13px;margin:12px 0 6px}input,select{width:100%;background:#11111b;color:var(--text);border:1px solid #403c55;border-radius:10px;padding:12px;font:inherit}input[type=file]{padding:10px}input:focus,select:focus{outline:2px solid #9a69ff88;border-color:var(--purple)}button{border:0;border-radius:10px;background:linear-gradient(100deg,var(--purple),#7149de);color:white;font:700 14px system-ui;padding:12px 16px;cursor:pointer}button.secondary{background:#2b293a;border:1px solid #454159}button.danger{background:#522431;border:1px solid #854352}button:disabled{opacity:.5;cursor:wait}.actions{display:flex;gap:10px;align-items:center;margin-top:18px}.note{font-size:13px}.status{padding:10px 12px;border-radius:9px;background:#242235;color:#d9d5e7;margin:14px 0;white-space:pre-wrap}.status.error{background:#3b202a;color:#ffb7c0}.status.ok{background:#17372f;color:#a8f1d0}.hidden{display:none!important}.list{display:grid;gap:10px}.item{border:1px solid var(--line);border-radius:12px;padding:13px 15px;display:flex;justify-content:space-between;gap:16px}.item small{display:block;color:var(--muted);margin-top:3px;overflow-wrap:anywhere}.pill{align-self:center;border:1px solid #4d426c;border-radius:999px;padding:4px 9px;color:#d7c6ff;font-size:11px;white-space:nowrap}.foot{font-size:12px;margin-top:20px}.tokenbox{max-width:550px}@media(max-width:650px){main{padding:26px 14px}.row{grid-template-columns:1fr}.card{padding:17px}.item{flex-direction:column;gap:8px}.pill{align-self:flex-start}}
  </style>
</head>
<body><main>
  <div class="brand">GH777 · Cloudflare Worker</div><h1>Gerenciador do catálogo</h1>
  <p class="lead">Envie pacotes .3105/.3106 para o catálogo protegido da IPA.</p>
  <section id="login" class="card tokenbox"><h2>Acesso administrativo</h2>
    <p class="note">Use o secret <code>ADMIN_TOKEN</code>. O token fica somente na memória desta página.</p>
    <label for="token">Token de administração</label><input id="token" type="password" autocomplete="current-password">
    <div class="actions"><button id="loginBtn" type="button">Acessar</button></div><div id="loginStatus" class="status hidden" role="status"></div>
  </section>
  <section id="panel" class="hidden">
    <div class="card"><h2>Adicionar item</h2><form id="uploadForm">
      <div class="row">
        <div><label for="name">Nome exibido</label><input id="name" name="name" maxlength="100" required></div>
        <div><label for="feature">Categoria</label><select id="feature" name="feature" required><option value="cache">Cache</option><option value="avatar">Avatar</option><option value="skin">Skin</option><option value="external">External</option><option value="holograma">Holograma</option></select></div>
      </div>
      <div class="row">
        <div><label for="game">Jogo</label><select id="game" name="game" required><option value="ff_normal">Free Fire Normal</option><option value="ff_max">Free Fire MAX</option></select></div>
        <div><label for="packageFormatVersion">Formato do pacote</label><select id="packageFormatVersion" name="packageFormatVersion" required><option value="1">Formato 1</option><option value="2" selected>Formato 2</option><option value="3">Formato 3</option></select></div>
      </div>
      <label for="file">Arquivo .3105 ou .3106 (máximo 20 MiB)</label><input id="file" name="file" type="file" accept=".3105,.3106,application/octet-stream" required>
      <label for="iconFile">Foto do patch (opcional; PNG, JPG ou WebP; máximo 2 MiB)</label><input id="iconFile" name="iconFile" type="file" accept="image/png,image/jpeg,image/webp,.png,.jpg,.jpeg,.webp">
      <p class="note">A foto será exibida no card do patch; os arquivos .3105/.3106 continuarão protegidos.</p>
      <label><input id="isPasswordProtected" name="isPasswordProtected" type="checkbox" value="true" style="width:auto;margin-right:8px">Pacote protegido por senha</label>
      <div id="passwordWrap" class="hidden"><label for="packagePassword">Senha interna do pacote</label><input id="packagePassword" name="packagePassword" type="password" autocomplete="new-password" maxlength="4096"><p class="note">Não será exibida no catálogo público; será enviada à IPA somente cifrada em manifesto assinado.</p></div>
      <div class="actions"><button id="uploadBtn" type="submit">Enviar e adicionar</button><span class="note">O pacote, a foto opcional e os metadados serão gravados no R2.</span></div>
    </form><div id="uploadStatus" class="status hidden" role="status"></div></div>
    <div class="card"><div class="actions" style="justify-content:space-between;margin-top:0"><h2 style="margin:0">Itens do catálogo</h2><button id="refreshBtn" type="button" class="secondary">Atualizar lista</button></div><div id="items" class="list" style="margin-top:16px"></div></div>
    <p class="foot">A senha do pacote nunca é retornada pelo endpoint administrativo de listagem nem pelo catálogo público.</p>
  </section>
</main>
<script>
(() => {
  let token = ""; const $ = (id) => document.getElementById(id);
  function status(node,text,kind){node.textContent=text;node.className="status"+(kind?" "+kind:"");node.classList.remove("hidden")}
  async function api(path,options={}){const headers=new Headers(options.headers||{});headers.set("Authorization","Bearer "+token);const r=await fetch(path,{...options,headers,cache:"no-store"});const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.error||("HTTP "+r.status));return d}
  function render(items){const root=$("items");root.replaceChildren();if(!items.length){const p=document.createElement("p");p.className="note";p.textContent="Nenhum item no catálogo.";root.append(p);return}for(const item of items){const row=document.createElement("div");row.className="item";const info=document.createElement("div");const title=document.createElement("strong");title.textContent=item.name;const meta=document.createElement("small");meta.textContent=[item.packageFilename,item.game,"formato "+item.packageFormatVersion,item.isPasswordProtected?"protegido por senha":"sem senha",item.hasIcon?"com foto":"sem foto"].join(" · ");info.append(title,meta);const badge=document.createElement("span");badge.className="pill";badge.textContent=item.feature;const remove=document.createElement("button");remove.type="button";remove.className="danger";remove.textContent="Remover";remove.addEventListener("click",async()=>{if(!confirm("Remover "+item.name+", o pacote e a foto do R2?"))return;remove.disabled=true;try{await api("/admin/api/items",{method:"DELETE",headers:{"Content-Type":"application/json"},body:JSON.stringify({id:item.id})});status($("uploadStatus"),"Item removido: "+item.name,"ok");await loadItems()}catch(e){status($("uploadStatus"),e.message,"error")}finally{remove.disabled=false}});row.append(info,badge,remove);root.append(row)}}
  async function loadItems(){render((await api("/admin/api/items")).items||[])}
  const protectedBox=$("isPasswordProtected"), password=$("packagePassword");
  protectedBox.addEventListener("change",()=>{$("passwordWrap").classList.toggle("hidden",!protectedBox.checked);password.required=protectedBox.checked;if(!protectedBox.checked)password.value=""});
  $("loginBtn").addEventListener("click",async()=>{const btn=$("loginBtn");token=$("token").value.trim();if(!token){status($("loginStatus"),"Informe o token de administração.","error");return}btn.disabled=true;try{await loadItems();$("login").classList.add("hidden");$("panel").classList.remove("hidden")}catch(e){token="";status($("loginStatus"),e.message,"error")}finally{btn.disabled=false}});
  $("refreshBtn").addEventListener("click",async()=>{try{await loadItems()}catch(e){status($("uploadStatus"),e.message,"error")}});
  $("uploadForm").addEventListener("submit",async(event)=>{event.preventDefault();const form=event.currentTarget,file=$("file").files[0],btn=$("uploadBtn");if(!file){status($("uploadStatus"),"Selecione um pacote.","error");return}if(protectedBox.checked&&!password.value){status($("uploadStatus"),"Informe a senha do pacote.","error");return}btn.disabled=true;status($("uploadStatus"),"Enviando pacote e atualizando catálogo…","");try{const result=await api("/admin/api/items",{method:"POST",body:new FormData(form)});form.reset();$("passwordWrap").classList.add("hidden");password.required=false;status($("uploadStatus"),"Item adicionado: "+result.item.name,"ok");await loadItems()}catch(e){status($("uploadStatus"),e.message,"error")}finally{btn.disabled=false}});
})();
</script></body></html>`;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: {
    "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff", ...headers,
  }});
}

function adminPage() {
  return new Response(ADMIN_HTML, { headers: {
    "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'",
  }});
}

async function tokenMatches(received, expected) {
  if (!received || !expected) return false;
  const enc = new TextEncoder();
  const [a, b] = await Promise.all([crypto.subtle.digest("SHA-256", enc.encode(received)), crypto.subtle.digest("SHA-256", enc.encode(expected))]);
  const aa = new Uint8Array(a), bb = new Uint8Array(b);
  let diff = aa.length ^ bb.length;
  for (let i = 0; i < aa.length; i++) diff |= aa[i] ^ bb[i];
  return diff === 0;
}

async function requireAdmin(request, env) {
  if (!env.ADMIN_TOKEN) return json({ error: "ADMIN_TOKEN secret is not configured" }, 503);
  const authorization = request.headers.get("Authorization") || "";
  const received = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  if (!(await tokenMatches(received, env.ADMIN_TOKEN))) return json({ error: "Unauthorized" }, 401);
  return null;
}

async function readCatalog(env) {
  const object = await env.PATCHES_BUCKET.get(CATALOG_KEY);
  if (!object) return { version: 1, items: [] };
  const data = JSON.parse(await object.text());
  if (!data || !Array.isArray(data.items)) throw new Error("Catalog data is invalid");
  return { ...data, version: Number(data.version) || 1, items: data.items };
}

async function writeCatalog(env, catalog) {
  await env.PATCHES_BUCKET.put(CATALOG_KEY, JSON.stringify(catalog), {
    httpMetadata: { contentType: "application/json; charset=utf-8", cacheControl: "no-store" },
  });
}

function toPublicItem(item) {
  return {
    id: item.id, name: item.name, feature: item.feature,
    packageURL: "https://gh777-ipa-catalog.marcelamartinszx12.workers.dev/patches/" + encodeURIComponent(item.id),
    packageFilename: item.packageFilename, packageSize: item.packageSize, packageSha256: item.packageSha256,
  };
}

function cleanFilename(raw) {
  const base = String(raw || "package.3105").split(/[\\/]/).pop();
  const safe = base.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "").slice(0, 120);
  return safe || "package.3105";
}

function detectIconContentType(file, bytes) {
  const filename = cleanFilename(file.name).toLowerCase();
  const expected = filename.endsWith(".png") ? "image/png"
    : filename.endsWith(".jpg") || filename.endsWith(".jpeg") ? "image/jpeg"
    : filename.endsWith(".webp") ? "image/webp" : null;
  const declared = String(file.type || "").toLowerCase();
  if (!expected || (declared && declared !== expected)) return null;
  const isPng = expected === "image/png" && bytes.length >= 8 &&
    bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47 &&
    bytes[4] === 0x0d && bytes[5] === 0x0a && bytes[6] === 0x1a && bytes[7] === 0x0a;
  const isJpeg = expected === "image/jpeg" && bytes.length >= 3 &&
    bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  const isWebp = expected === "image/webp" && bytes.length >= 12 &&
    String.fromCharCode(...bytes.subarray(0, 4)) === "RIFF" &&
    String.fromCharCode(...bytes.subarray(8, 12)) === "WEBP";
  return isPng || isJpeg || isWebp ? expected : null;
}

async function adminItems(request, env) {
  const denied = await requireAdmin(request, env);
  if (denied) return denied;
  if (!env.PATCHES_BUCKET) return json({ error: "PATCHES_BUCKET binding is not configured" }, 503);

  if (request.method === "GET") {
    try {
      const catalog = await readCatalog(env);
      return json({ items: catalog.items.map((item) => ({
        id: item.id, name: item.name, feature: item.feature, game: item.game,
        packageFilename: item.packageFilename, packageSize: item.packageSize,
        packageFormatVersion: item.packageFormatVersion, isPasswordProtected: item.isPasswordProtected === true,
        hasIcon: typeof item.iconR2Key === "string" && item.iconR2Key.length > 0,
        updatedAt: item.updatedAt,
      })) });
    } catch { return json({ error: "Catalog is unavailable" }, 500); }
  }

  if (request.method === "DELETE") {
    let id;
    try { id = String((await request.json()).id || "").trim(); }
    catch { return json({ error: "Invalid JSON body" }, 400); }
    if (!id || id.length > 80) return json({ error: "Choose a catalog item" }, 400);
    try {
      const catalog = await readCatalog(env);
      const item = catalog.items.find((candidate) => candidate.id === id);
      if (!item) return json({ error: "Catalog item not found" }, 404);
      const previousItems = catalog.items, previousVersion = catalog.version;
      catalog.items = catalog.items.filter((candidate) => candidate.id !== id);
      catalog.version += 1;
      await writeCatalog(env, catalog);
      try { if (item.r2Key) await env.PATCHES_BUCKET.delete(item.r2Key); }
      catch {
        catalog.items = previousItems; catalog.version = previousVersion;
        await writeCatalog(env, catalog).catch(() => {});
        return json({ error: "Could not remove file; catalog rollback was attempted" }, 500);
      }
      if (item.iconR2Key) await env.PATCHES_BUCKET.delete(item.iconR2Key).catch(() => {});
      return json({ removed: { id: item.id, name: item.name, packageFilename: item.packageFilename } });
    } catch { return json({ error: "Catalog item removal failed" }, 500); }
  }

  let form;
  try { form = await request.formData(); }
  catch { return json({ error: "Invalid multipart form" }, 400); }
  const file = form.get("file"), iconFile = form.get("iconFile"), name = String(form.get("name") || "").trim().slice(0, 100);
  const feature = String(form.get("feature") || "").trim().toLowerCase();
  const game = String(form.get("game") || "").trim().toLowerCase();
  const packageFormatVersion = Number(form.get("packageFormatVersion"));
  const isPasswordProtected = form.get("isPasswordProtected") === "true";
  const packagePassword = isPasswordProtected ? String(form.get("packagePassword") || "") : "";
  if (!file || typeof file.arrayBuffer !== "function") return json({ error: "Choose a .3105 or .3106 file" }, 400);
  if (!name) return json({ error: "Enter a display name" }, 400);
  if (!FEATURES.has(feature)) return json({ error: "Choose a supported category" }, 400);
  if (!GAMES.has(game)) return json({ error: "Choose a supported game" }, 400);
  if (!FORMATS.has(packageFormatVersion)) return json({ error: "Choose package format 1, 2, or 3" }, 400);
  const fileName = cleanFilename(file.name);
  if (!/\.(3105|3106)$/i.test(fileName)) return json({ error: "Only .3105 and .3106 files are accepted" }, 400);
  if (!file.size || file.size > MAX_UPLOAD_BYTES) return json({ error: "File must be between 1 byte and 20 MiB" }, 413);
  const hasIconFile = Boolean(iconFile && typeof iconFile.arrayBuffer === "function" && iconFile.size > 0);
  if (hasIconFile && iconFile.size > MAX_ICON_UPLOAD_BYTES) return json({ error: "Patch photo must not exceed 2 MiB" }, 413);
  if (isPasswordProtected && (!packagePassword || new TextEncoder().encode(packagePassword).length > 4096)) {
    return json({ error: "Protected package password must be 1-4096 UTF-8 bytes" }, 400);
  }

  const bytes = new Uint8Array(await file.arrayBuffer());
  const iconBytes = hasIconFile ? new Uint8Array(await iconFile.arrayBuffer()) : null;
  const iconContentType = hasIconFile ? detectIconContentType(iconFile, iconBytes) : null;
  if (hasIconFile && !iconContentType) return json({ error: "Patch photo must be a valid PNG, JPG, or WebP image" }, 400);
  const hashBuffer = await crypto.subtle.digest("SHA-256", bytes);
  const packageSha256 = Array.from(new Uint8Array(hashBuffer), (byte) => byte.toString(16).padStart(2, "0")).join("");
  const id = crypto.randomUUID(), r2Key = `patches/${id}/${fileName}`;
  const iconFileName = hasIconFile ? cleanFilename(iconFile.name) : "";
  const iconR2Key = hasIconFile ? `icons/${id}/${iconFileName}` : null;
  const item = {
    id, name, feature, game, packageFilename: fileName, r2Key,
    packageSize: bytes.byteLength, packageSha256, packageFormatVersion,
    isPasswordProtected, secureTransportVersion: 2, updatedAt: Date.now(),
    ...(iconR2Key ? { iconR2Key, iconContentType } : {}),
    ...(isPasswordProtected ? { packagePassword } : {}),
  };
  try {
    const catalog = await readCatalog(env);
    await env.PATCHES_BUCKET.put(r2Key, bytes, {
      httpMetadata: { contentType: "application/octet-stream", contentDisposition: `attachment; filename=\"${fileName}\"` },
      customMetadata: { catalogId: id },
    });
    try {
      if (iconR2Key && iconBytes) {
        await env.PATCHES_BUCKET.put(iconR2Key, iconBytes, {
          httpMetadata: { contentType: iconContentType, cacheControl: "private, no-store" },
          customMetadata: { catalogId: id, assetType: "patch-icon" },
        });
      }
      catalog.items.push(item); catalog.version += 1; await writeCatalog(env, catalog);
    } catch (error) {
      await env.PATCHES_BUCKET.delete(r2Key).catch(() => {});
      if (iconR2Key) await env.PATCHES_BUCKET.delete(iconR2Key).catch(() => {});
      throw error;
    }
    return json({ item: {
      id, name, feature, game, packageFilename: fileName, packageSize: bytes.byteLength,
      packageFormatVersion, isPasswordProtected, hasIcon: Boolean(iconR2Key), updatedAt: item.updatedAt,
    } }, 201);
  } catch { return json({ error: "Upload or catalog update failed" }, 500); }
}

export default {
  async fetch(request, env) {
    // Secure routes must run first, especially the legacy /patches/{id} downgrade path.
    const secureResponse = await handleSecureApi(request, env);
    if (secureResponse) return secureResponse;

    const url = new URL(request.url), path = url.pathname;
    if ((path === "/admin" || path === "/admin/") && request.method === "GET") return adminPage();
    if (path === "/api/mobile/catalog" && request.method === "GET") {
      try { const catalog = await readCatalog(env); return json({ patches: catalog.items.map(toPublicItem) }); }
      catch { return json({ error: "Catalog is unavailable" }, 500); }
    }
    if (path === "/admin/api/items" && ["GET", "POST", "DELETE"].includes(request.method)) return adminItems(request, env);
    if (path.startsWith("/admin/api/")) return json({ error: "Not found" }, 404);
    if (request.method !== "GET") return json({ error: "Method not allowed" }, 405, { Allow: "GET" });
    return json({ error: "Not found" }, 404);
  },
};
