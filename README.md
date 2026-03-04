# ceep — Cookie Encryptor Envoy Plugin

Envoy WASM plugin that intercepts HTTP requests, reads a configurable header
(e.g. `x-example` set by someone after a successful authentication),
encrypts its value with **AES-256-CBC** and stores the result as a `Set-Cookie` header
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
5. It encrypts the header value with AES-256-CBC (random or fixed IV).
6. It injects a `Set-Cookie` header using the request authority as the cookie domain.

---

## Cookie encryption format

**Random IV** (default, `ENCRYPTION_IV` not set):

```
Set-Cookie: <cookie_name>=<base64(IV[16] || ciphertext)>; Path=/; Domain=<domain>; SameSite=Lax;
```

**Fixed IV** (`ENCRYPTION_IV` set to 16 bytes):

```
Set-Cookie: <cookie_name>=<base64(ciphertext)>; Path=/; Domain=<domain>; SameSite=Lax;
```

| Field     | Details                                                            |
| --------- | ------------------------------------------------------------------ |
| Algorithm | AES-256-CBC                                                        |
| Key size  | 32 bytes (raw, not base64)                                         |
| IV        | Random 16 bytes prepended to ciphertext, or fixed 16 bytes shared  |
| Padding   | PKCS#7                                                             |
| Encoding  | Standard base64 (RFC 4648)                                         |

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
