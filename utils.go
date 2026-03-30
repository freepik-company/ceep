package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
)

// encryptAES256GCM encrypts plaintext using AES-256-GCM with a random 12-byte nonce.
//
// Output format (Akamai-compatible): base64(nonce[12] || ciphertext || tag[16])
// The 16-byte authentication tag is cryptographically bound to nonce and ciphertext.
//
// Akamai side to decrypt:
//   - Algorithm  : AES-256-GCM
//   - Key        : the same 32-byte raw key
//   - Nonce      : first 12 bytes of the base64-decoded cookie value
//   - Sealed     : remaining bytes (ciphertext concatenated with 16-byte tag, as from Seal/Open)
func encryptAES256GCM(key []byte, plaintext string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("failed to create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("failed to create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("failed to generate random nonce: %w", err)
	}

	sealed := gcm.Seal(nil, nonce, []byte(plaintext), nil)
	buf := append(nonce, sealed...)

	// Standard base64 is valid in cookie values (RFC 6265) and is what Akamai expects.
	return base64.StdEncoding.EncodeToString(buf), nil
}

// domainEntry represents a single domain configuration entry.
type domainEntry struct {
	// domain is the domain pattern to match against (e.g. "*.example.com", "example.com").
	domain string

	// wildcardMatchesBase controls whether a wildcard pattern like *.foo.com
	// also matches the base domain foo.com itself.
	wildcardMatchesBase bool
}

// matchDomain checks whether authority matches any entry in the configured domains list
// and returns the cookie domain to use, or empty string if no match.
//
// Rules:
//   - "*.example.com"  matches any subdomain of example.com (e.g. algo.example.com)
//     and returns ".example.com" as the cookie domain so it covers all subdomains.
//     When the entry has wildcard_matches_base: true it also matches example.com itself.
//   - "example.com"    matches exactly example.com and returns "example.com".
//   - "algo.pepe.com"  matches exactly algo.pepe.com and returns "algo.pepe.com".
func matchDomain(authority string, domains []domainEntry) string {
	for _, e := range domains {
		if strings.HasPrefix(e.domain, "*.") {
			base := e.domain[1:] // ".example.com"
			if strings.HasSuffix(authority, base) {
				return base
			}
			if e.wildcardMatchesBase && authority == base[1:] {
				return base
			}
		} else {
			if authority == e.domain {
				return e.domain
			}
		}
	}
	return ""
}
