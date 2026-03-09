# ceep — Cookie Encryptor Envoy Plugin

Envoy WASM plugin that intercepts HTTP requests, reads a configurable header
(e.g. `x-example` set by someone after a successful authentication),
encrypts its value with **AES-256-CBC** (or sets a fixed value) and stores the
result as a `Set-Cookie` header in the response so downstream services
(e.g. Akamai) can read it.

Built on [`proxy-wasm-go-sdk`](https://github.com/proxy-wasm/proxy-wasm-go-sdk).
Module: `github.com/freepik-company/ceep`.

---

## How it works

1. The plugin intercepts every HTTP response passing through the Envoy sidecar.
2. It reads the response header named by `header_to_encrypt_name`.
3. If the header is absent or empty, the plugin does nothing and continues.
4. It checks the request `:authority` header against the configured `cookie_domains` list.
   If the authority is not in the list, the plugin skips and continues.
5. Depending on the configured mode it either:
   - Encrypts the header value with AES-256-CBC (random or fixed IV), or
   - Uses a static cookie value loaded from the `CEEP_STATIC_COOKIE_VALUE` environment variable.
6. It injects a `Set-Cookie` header using the request authority as the cookie domain.

---

## Cookie value modes

The plugin supports three modes for generating the cookie value:

### Random IV (default)

A random 16-byte IV is generated per request and prepended to the ciphertext.
Only `CEEP_ENCRYPTION_KEY` is required.

```
Set-Cookie: <cookie_name>=<base64(IV[16] || ciphertext)>; Path=/; Domain=<domain>; SameSite=Lax;
```

### Fixed IV

A shared 16-byte IV is loaded from `CEEP_ENCRYPTION_IV` at startup.
The IV is **not** included in the output. Set `iv_mode: "fixed"` in `pluginConfig`.

```
Set-Cookie: <cookie_name>=<base64(ciphertext)>; Path=/; Domain=<domain>; SameSite=Lax;
```

### Static cookie value

No encryption is performed. The cookie value is taken directly from the
`CEEP_STATIC_COOKIE_VALUE` environment variable. Set `set_static_cookie_value: true`
in `pluginConfig`.

```
Set-Cookie: <cookie_name>=<CEEP_STATIC_COOKIE_VALUE>; Path=/; Domain=<domain>; SameSite=Lax;
```

### Encryption details (Random IV / Fixed IV modes)

| Field     | Details                                                           |
| --------- | ----------------------------------------------------------------- |
| Algorithm | AES-256-CBC                                                       |
| Key size  | 32 bytes (raw, not base64)                                        |
| IV        | Random 16 bytes prepended to ciphertext, or fixed 16 bytes shared |
| Padding   | PKCS#7                                                            |
| Encoding  | Standard base64 (RFC 4648)                                        |

### Decryption pseudocode (e.g. Akamai EdgeWorkers)

Random IV:

```javascript
const raw = atob(cookieValue);
const iv = raw.slice(0, 16);
const payload = raw.slice(16);
const value = aes256cbcDecrypt(key, iv, payload);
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
