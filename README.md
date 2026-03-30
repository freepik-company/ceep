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

The plugin supports three modes for generating the cookie value:

### Random IV (default)

A random 16-byte IV is generated per request and prepended to the ciphertext.
Only `CEEP_ENCRYPTION_KEY` is required.

```
Set-Cookie: <cookie_name>=<base64(nonce[12] || AES-256-GCM(header_value))>; Path=/; Domain=<domain>; SameSite=Lax; HttpOnly; Secure
```

| Field     | Details                                                                 |
| --------- | ----------------------------------------------------------------------- |
| Algorithm | AES-256-GCM (AEAD)                                                      |
| Key size  | 32 bytes (raw, not base64)                                              |
| Nonce     | Random 12 bytes, prepended to ciphertext (same layout as the former IV) |
| Tag       | 16 bytes, appended by GCM and verified on decrypt (forgery fails Open)    |
| Encoding  | Standard base64 (RFC 4648)                                              |

On Akamai, configure decryption with a **random nonce per cookie** (do not use `iv_mode: "fixed"`; it breaks semantic security).

### Decryption pseudocode (e.g. Akamai EdgeWorkers)

Random IV:

```javascript
const raw = atob(cookieValue); // base64-decode
const nonce = raw.slice(0, 12);
const sealed = raw.slice(12); // ciphertext || 16-byte tag
const value = aes256gcmOpen(key, nonce, sealed); // must verify tag (authentication error on tampering)
```

Fixed IV:

```javascript
const payload = atob(cookieValue);
const value = aes256cbcDecrypt(key, sharedIV, payload);
```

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
