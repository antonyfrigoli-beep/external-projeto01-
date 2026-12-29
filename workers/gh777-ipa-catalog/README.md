# PatchHub secure mobile API (publicada no Cloudflare; atualização da IPA pendente)

Este diretório contém `worker.js` (handler integrado), `secure-api.js`, o schema D1 `schema.sql` e testes. A versão 13 foi enviada e publicada no Worker `gh777-ipa-catalog` em 2026-12-29: deployment `5b0fcd63-0d52-480a-83f5-dd6eb4afecc3`, com 100% do tráfego na versão `2045f0fb-6b16-4732-816a-15c20b37ed07`. Os hashes dos módulos enviados foram conferidos contra os arquivos locais. As alterações do repositório seguem locais e não foram commitadas nem enviadas por push.

## Contrato

Rotas implementadas: `GET /api/mobile/catalog`, `POST /api/mobile/session`, `POST /api/mobile/patches/{id}/manifest` e `GET /api/mobile/patches/{id}/download`. O endpoint público legado `/patches/{id}` é recusado sem fallback. Cada rota protegida revalida a licença pelo endpoint existente `POST https://gh777-license-api.marcelamartinszx12.workers.dev/api/keys/validate` com `{key,deviceId}` e usa o mesmo parser aceito pelo app (incluindo wrappers `result.data.json`), exigindo simultaneamente `success:true`, `active:true` e `status:"active"`. O Worker `gh777-license-api` não foi alterado e não há fallback permissivo em caso de falha.

O catálogo é lido de `config/catalog.json` no binding R2 `PATCHES_BUCKET`. Só são expostos registros completos com `game` em `ff_normal`/`ff_max`, feature permitida, tamanho até 25 MiB, SHA-256 hexadecimal, formato 1–3, flag booleana de proteção e secure transport v2. Respostas do catálogo contêm os campos que o app consome e nunca contêm a senha do pacote. A senha, quando necessária, só é buscada no campo interno `packagePassword` e aparece cifrada no manifesto.

A sessão implementa ECDH P-256 (X9.63), HKDF-SHA256 e AES-256-GCM no formato do cliente; manifestos são envelopes Ed25519 sobre os bytes JSON exatos representados em base64url. A chave da sessão é guardada cifrada em D1. Tickets são hashes e o uso é marcado por `UPDATE ... WHERE used_at IS NULL ... RETURNING`, antes da entrega, para impedir repetição. O download revalida licença/aparelho/sessão, confere metadados e R2 size/hash e entrega ciphertext AES-GCM (ciphertext concatenado com tag), sem armazenar pacote em resposta pública.

## Bindings e configuração publicada

- `PATCHES_BUCKET`: binding R2 para `gh777-app-assets`, que contém `config/catalog.json` e os objetos `r2Key`.
- `DB`: binding D1 para `gh777-patchhub-sessions` (UUID `6c956ccd-2554-4a3d-9300-083130c8c23a`). O schema de sessões/tickets foi aplicado e o banco está vinculado à versão publicada.
- Secrets Store Cloudflare `gh777-ipa-catalog-secrets`, ID `65ddac1f116d48a7bfb7b5de1e48d638`, com `PATCHHUB_ED25519_PKCS8` (secret ID `31fcb3b45640466d8892429df949307b`) e `SESSION_STATE_KEY` (secret ID `80a11ec8cdfe44bca27a896570d01631`); ambos foram vinculados à versão. Seus valores nunca foram recuperados para exibição nem escritos no repositório.
- `ADMIN_TOKEN`: o binding existente `plain_text` foi preservado com `keep_bindings:["plain_text"]`; seu valor não foi lido nem alterado.
- Compatibilidade preservada: `2026-11-27`, sem flags adicionais.

A chave pública pinada localmente na IPA é `rpKwg7KeKkbgbExyAe/u/DHesQwHWw8nPjD2oHShKFs=` (`patchhub-ed25519-v1`), correspondente à chave privada na Secrets Store. A mudança na IPA está apenas no repositório local; a IPA ainda precisa ser atualizada e instalada para usar o novo pin e o protocolo publicado.

O uploader aceita `ff_normal`/`ff_max`, formato 1–3 e, quando marcado como protegido, uma senha de até 4096 bytes. O formato deve corresponder ao valor gravado no pacote; a extensão `.3105`/`.3106` não determina automaticamente esse campo. A senha é mantida apenas no JSON privado do catálogo/R2 e não é retornada pelo endpoint administrativo de listagem nem pelo catálogo; na rota privada da IPA, o módulo a inclui somente cifrada no manifesto assinado.

## Verificações e próximos passos

- A API Cloudflare confirma o deployment `5b0fcd63-0d52-480a-83f5-dd6eb4afecc3` com 100% na versão `2045f0fb-6b16-4732-816a-15c20b37ed07` e os bindings esperados.
- Smoke tests públicos: sem credenciais, `GET /api/mobile/catalog` responde `{"error":"License rejected"}`; `GET /patches/__deployment_probe__` responde `{"error":"Not found"}`; `/admin` carrega e `/admin/api/items` sem token responde `{"error":"Unauthorized"}`.
- Os testes locais de sintaxe, integração do uploader, protocolo criptográfico e auditoria de segurança passaram antes e foram repetidos após o deploy. Não foi feita uma sessão real da IPA com licença ativa nem download real; nenhum valor de licença foi fornecido ou utilizado para esse teste.
- Próximo passo: reconstruir, publicar e instalar uma IPA com o novo pin antes de retomar os patches nas instalações antigas. A usuária aceitou a interrupção até essa atualização.

Executar os testes a partir da raiz do repositório: `node --input-type=module --check < workers/gh777-ipa-catalog/worker.js`, `node --input-type=module --check < workers/gh777-ipa-catalog/secure-api.js`, `node workers/gh777-ipa-catalog/test-worker-integration.mjs`, `node workers/gh777-ipa-catalog/test-secure-api.mjs` e `python3 tools/validate_patch_security.py`. Não registrar tokens, license keys, device IDs ou dados de pacote. Respostas privadas incluem `Cache-Control: no-store`.
