# ceep — Cookie Encryptor Envoy Plugin

Envoy WASM plugin that intercepts HTTP requests, reads a configurable header
(e.g. `x-example` set by someone after a successful authentication),
encrypts its value with **AES-256-GCM** (AEAD) and stores the result as a `Set-Cookie` header
in the response so downstream services (e.g. Akamai) can read it.

Built on [`proxy-wasm-go-sdk`](https://github.com/proxy-wasm/proxy-wasm-go-sdk).
Module: `github.com/freepik-company/ceep`.

---

## How it works

1. The plugin intercepts every HTTP response passing through the Envoy sidecar.
2. It reads the response header named by `header_to_encrypt_name`.
3. If the header is absent or empty, the plugin does nothing and continues.
4. It checks the request `:authority` header against the configured `cookie_domains` list.
   If the authority is not in the list, the plugin skips and continues.
5. It encrypts the header value with AES-256-GCM (random 12-byte nonce per request).
6. It injects a `Set-Cookie` header using the request authority as the cookie domain.

---

## Cookie value modes

### Encrypted header (default)

Requires `CEEP_ENCRYPTION_KEY` (32 raw bytes). Each request uses a **new random 12-byte nonce** prepended to the GCM ciphertext and tag.

```
Set-Cookie: <cookie_name>=<base64(nonce[12] || AES-256-GCM(header_value))>; Path=/; Domain=<domain>; SameSite=Lax; HttpOnly; Secure
```

| Field     | Details                                                                 |
| --------- | ----------------------------------------------------------------------- |
| Algorithm | AES-256-GCM (AEAD)                                                      |
| Key size  | 32 bytes (raw, not base64)                                              |
| Nonce     | Random 12 bytes, prepended to the sealed payload                         |
| Tag       | 16 bytes, appended by GCM and verified on decrypt                        |
| Encoding  | Standard base64 (RFC 4648)                                              |

On Akamai (or any consumer), read the nonce from the first 12 bytes after base64 decode; do **not** use a fixed nonce/IV for all cookies — that would break semantic security.

### Decryption pseudocode (e.g. Akamai EdgeWorkers)

```javascript
const raw = atob(cookieValue); // base64-decode
const nonce = raw.slice(0, 12);
const sealed = raw.slice(12); // ciphertext || 16-byte tag
const value = aes256gcmOpen(key, nonce, sealed); // authentication error if tampered
```

### Static cookie value

With `set_static_cookie_value: true` and `CEEP_STATIC_COOKIE_VALUE`, the cookie value is set from env with no encryption (see samples in `docs/samples/`).

---

## Configuration

See [`docs/samples/`](docs/samples/) for full configuration and deployment examples.

---

## Build

Requires Go 1.24+.

```bash
# Build WASM binary → dist/main.wasm
make build

# Build OCI image locally
make docker-build IMG=ghcr.io/freepik-company/ceep:v0.1.0

# Build and push multi-arch OCI image (linux/amd64, linux/arm64)
make docker-buildx IMG=ghcr.io/freepik-company/ceep:v0.1.0
```

---

## License

Apache-2.0
