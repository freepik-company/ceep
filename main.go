// This WASM plugin for Envoy is designed to intercept oauth2-proxy responses,
// read X-Auth-Request-Email header and inject it encrypted (AES-256-CBC) as the
// _extauth_signed_email cookie so Akamai can use it to bypass rate-limit rules
// for authenticated users.
//
// The AES-256 encryption key is loaded from the ENCRYPTION_KEY environment variable,
// injected at runtime by Istio from a Kubernetes Secret (WasmPlugin.vmConfig.env),
// so the key never appears in any YAML file committed to the repository.
//
// Cookie value modes:
//   - Random IV (default): base64(IV[16 bytes] || AES-256-CBC(email))
//   - Fixed IV (ENCRYPTION_IV set): base64(AES-256-CBC(email))
//   - Static value (set_static_cookie_value: true): CEEP_STATIC_COOKIE_VALUE env var used as-is
//
// Ref: https://github.com/tetratelabs/proxy-wasm-go-sdk/blob/main/examples/http_headers/

package main

import (
	"fmt"
	"os"

	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm"
	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm/types"
	"github.com/tidwall/gjson"
)

const (
	// HttpHeaderEmail is the header oauth2-proxy sets on successful authentication.
	HttpHeaderEmail = "x-auth-request-email"

	// EnvEncryptionKey is the environment variable holding the AES-256 key.
	// Injected by WasmPlugin.vmConfig.env from a Kubernetes Secret.
	EnvEncryptionKey = "CEEP_ENCRYPTION_KEY"

	// EnvEncryptionIV is the optional environment variable holding a fixed 16-byte IV.
	// When set, the IV is NOT prepended to the ciphertext (both sides already know it).
	// When unset, a random IV is generated per request and prepended to the output.
	EnvEncryptionIV = "CEEP_ENCRYPTION_IV"

	// EnvStaticCookieValue is the environment variable holding a fixed cookie value.
	// When set_static_cookie_value is true, this value is used directly as the cookie
	// value without any encryption.
	EnvStaticCookieValue = "CEEP_STATIC_COOKIE_VALUE"
)

func main() {
	//proxywasm.SetVMContext(&vmContext{})
}

func init() {
	proxywasm.SetVMContext(&vmContext{})
}

// vmContext implements types.VMContext.
type vmContext struct {
	// Embed the default VM context here,
	// so that we don't need to reimplement all the methods.
	types.DefaultVMContext
}

// NewPluginContext implements types.VMContext.
func (*vmContext) NewPluginContext(contextID uint32) types.PluginContext {
	return &pluginContext{}
}

// pluginContext implements types.PluginContext.
type pluginContext struct {
	// Embed the default plugin context here,
	// so that we don't need to reimplement all the methods.
	types.DefaultPluginContext

	// Following fields are configured during OnPluginStart.

	// encryptionKey is the AES-256 key (exactly 32 bytes).
	// Loaded from the ENCRYPTION_KEY environment variable.
	encryptionKey []byte

	// encryptionIV is the fixed 16-byte IV (only used when ivMode is "fixed").
	encryptionIV []byte

	// ivMode is "random" or "fixed".
	ivMode string

	// setStaticCookieValue indicates whether to use a fixed cookie value from env
	// instead of encrypting the header value dynamically.
	setStaticCookieValue bool

	// staticCookieValue is the fixed value to use as the cookie value
	// when setStaticCookieValue is true.
	staticCookieValue string

	// cookieName is the name of the Set-Cookie header to inject.
	cookieName string

	// cookieDomains is the list of domain entries to match against.
	cookieDomains []domainEntry

	// headerToEncryptName is the name of the header to encrypt.
	headerToEncryptName string
}

// OnPluginStart implements types.PluginContext.
func (p *pluginContext) OnPluginStart(pluginConfigurationSize int) types.OnPluginStartStatus {
	proxywasm.LogCritical("loading plugin config")

	// Read optional cookie settings from pluginConfig (non-sensitive).
	// Defaults are used when pluginConfig is absent or fields are empty.
	p.cookieName = "_extauth_example"
	p.cookieDomains = []domainEntry{{domain: ".example.com"}}
	p.headerToEncryptName = "x-example"

	data, err := proxywasm.GetPluginConfiguration()
	if err != nil {
		proxywasm.LogCriticalf(`error getting configuration. Err: %s`, err.Error())
		return types.OnPluginStartStatusOK
	}

	if !gjson.Valid(string(data)) {
		proxywasm.LogCritical(`invalid configuration format; expected {"cookie_name": "...", "cookie_domain": "..."}`)
		return types.OnPluginStartStatusOK
	}

	if v := gjson.Get(string(data), "cookie_name").Str; v != "" {
		p.cookieName = v
	}

	if v := gjson.Get(string(data), "cookie_domains").Array(); len(v) != 0 {
		p.cookieDomains = []domainEntry{}
		for _, entry := range v {
			p.cookieDomains = append(p.cookieDomains, domainEntry{
				domain:              entry.Get("domain").Str,
				wildcardMatchesBase: entry.Get("wildcard_matches_base").Bool(),
			})
		}
	}

	if v := gjson.Get(string(data), "header_to_encrypt_name").Str; v != "" {
		p.headerToEncryptName = v
	}

	p.setStaticCookieValue = gjson.Get(string(data), "set_static_cookie_value").Bool()

	if p.setStaticCookieValue {
		staticValue := os.Getenv(EnvStaticCookieValue)
		if staticValue == "" {
			proxywasm.LogCriticalf("%s environment variable is required when set_static_cookie_value is true", EnvStaticCookieValue)
			return types.OnPluginStartStatusFailed
		}
		p.staticCookieValue = staticValue
		proxywasm.LogDebugf("plugin configured: cookie_name=%s cookie_domains=%v header_to_encrypt_name=%s set_static_cookie_value=true", p.cookieName, p.cookieDomains, p.headerToEncryptName)
		return types.OnPluginStartStatusOK
	}

	// Read the AES-256 encryption key from env var (injected from a Kubernetes Secret).
	// This keeps the key out of any YAML file in the repository.
	encryptionKey := os.Getenv(EnvEncryptionKey)
	if encryptionKey == "" {
		proxywasm.LogCriticalf("%s environment variable is required but not set", EnvEncryptionKey)
		return types.OnPluginStartStatusFailed
	}

	if len(encryptionKey) != 32 {
		proxywasm.LogCriticalf("%s must decode to exactly 32 bytes for AES-256, got %d", EnvEncryptionKey, len(encryptionKey))
		return types.OnPluginStartStatusOK
	}

	p.encryptionKey = []byte(encryptionKey)

	p.ivMode = "random"
	if v := gjson.Get(string(data), "iv_mode").Str; v != "" {
		p.ivMode = v
	}

	if p.ivMode == "fixed" {
		encryptionIV := os.Getenv(EnvEncryptionIV)
		if encryptionIV == "" {
			proxywasm.LogCriticalf("%s environment variable is required when iv_mode is \"fixed\"", EnvEncryptionIV)
			return types.OnPluginStartStatusFailed
		}

		if len(encryptionIV) != 16 {
			proxywasm.LogCriticalf("%s must be exactly 16 bytes, got %d", EnvEncryptionIV, len(encryptionIV))
			return types.OnPluginStartStatusFailed
		}

		p.encryptionIV = []byte(encryptionIV)
	}

	proxywasm.LogDebugf("plugin configured: cookie_name=%s cookie_domains=%v header_to_encrypt_name=%s iv_mode=%s", p.cookieName, p.cookieDomains, p.headerToEncryptName, p.ivMode)
	return types.OnPluginStartStatusOK
}

// httpContext implements types.HttpContext.
type httpContext struct {
	// Embed the default http context here,
	// so that we don't need to reimplement all the methods.
	types.DefaultHttpContext
	contextID uint32

	// encryptionKey is the AES-256 key used to encrypt the email value.
	encryptionKey []byte

	// encryptionIV is the fixed 16-byte IV (only used when ivMode is "fixed").
	encryptionIV []byte

	// ivMode is "random" or "fixed".
	ivMode string

	// setStaticCookieValue indicates whether to use a fixed cookie value from env.
	setStaticCookieValue bool

	// staticCookieValue is the fixed value to use as the cookie value.
	staticCookieValue string

	// cookieName is the name of the Set-Cookie header to inject.
	cookieName string

	// cookieDomains is the list of domain entries to match against.
	cookieDomains []domainEntry

	// headerToEncryptName is the name of the header to encrypt.
	headerToEncryptName string

	// encryptedHeaderValue holds the encrypted value from request phase for use in response phase.
	encryptedHeaderValue string

	// authority holds the request authority for use in response phase.
	authority string
}

// NewHttpContext implements types.PluginContext.
func (p *pluginContext) NewHttpContext(contextID uint32) types.HttpContext {
	return &httpContext{
		contextID:            contextID,
		encryptionKey:        p.encryptionKey,
		encryptionIV:         p.encryptionIV,
		ivMode:               p.ivMode,
		setStaticCookieValue: p.setStaticCookieValue,
		staticCookieValue:    p.staticCookieValue,
		cookieName:           p.cookieName,
		cookieDomains:        p.cookieDomains,
		headerToEncryptName:  p.headerToEncryptName,
	}
}

// OnHttpResponseHeaders implements types.HttpContext.
// Reads X-Auth-Request-Email from the oauth2-proxy response and injects
// the encrypted value as _extauth_signed_email Set-Cookie header.
func (h *httpContext) OnHttpRequestHeaders(numHeaders int, endOfStream bool) types.Action {

	headerValue, err := proxywasm.GetHttpRequestHeader(h.headerToEncryptName)
	if err != nil {
		proxywasm.LogCriticalf("Header %s not found, skipping encryption", h.headerToEncryptName)
		return types.ActionContinue
	}

	if headerValue == "" {
		proxywasm.LogCriticalf("Email is empty, skipping encryption")
		return types.ActionContinue
	}

	// Sacar el Hostname de la request de los varios sitios posibles con check de error
	authority, err := proxywasm.GetHttpRequestHeader(":authority")
	if err != nil {
		proxywasm.LogCriticalf("failed to get authority: %v", err)
		return types.ActionContinue
	}

	// Match authority against configured domains (supports wildcards like *.example.com).
	// cookieDomain is set to the base domain (e.g. .example.com) for wildcard entries.
	cookieDomain := matchDomain(authority, h.cookieDomains)
	if cookieDomain == "" {
		proxywasm.LogCriticalf("Authority %s not in cookie domains, skipping encryption", authority)
		return types.ActionContinue
	}

	if h.setStaticCookieValue {
		h.encryptedHeaderValue = h.staticCookieValue
		h.authority = cookieDomain
		return types.ActionContinue
	}

	var iv []byte
	var prependIV bool

	switch h.ivMode {
	case "fixed":
		iv = h.encryptionIV
		prependIV = false
	default:
		var err error
		iv, err = generateRandomIV()
		if err != nil {
			proxywasm.LogCriticalf("failed to generate IV: %v", err)
			return types.ActionContinue
		}
		prependIV = true
	}

	encryptedHeaderValue, err := encryptAES256CBC(h.encryptionKey, iv, headerValue, prependIV)
	if err != nil {
		proxywasm.LogCriticalf("failed to encrypt email: %v", err)
		return types.ActionContinue
	}

	h.encryptedHeaderValue = encryptedHeaderValue
	h.authority = cookieDomain

	return types.ActionContinue
}

// OnHttpResponseHeaders implements types.HttpContext.
// Reads X-Auth-Request-Email from the oauth2-proxy response and injects
// the encrypted value as _extauth_signed_email Set-Cookie header.
func (h *httpContext) OnHttpResponseHeaders(numHeaders int, endOfStream bool) types.Action {

	if h.encryptedHeaderValue == "" {
		proxywasm.LogCriticalf("no encrypted header value stored, skipping cookie injection")
		return types.ActionContinue
	}

	cookieValue := fmt.Sprintf("%s=%s; Path=/; Domain=%s; SameSite=Lax;", h.cookieName, h.encryptedHeaderValue, h.authority)

	if err := proxywasm.AddHttpResponseHeader("set-cookie", cookieValue); err != nil {
		proxywasm.LogCriticalf("failed to add Set-Cookie header: %v", err)
	}

	return types.ActionContinue
}
