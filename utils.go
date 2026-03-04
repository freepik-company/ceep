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

// generateRandomIV returns a cryptographically random 16-byte IV.
func generateRandomIV() ([]byte, error) {
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, fmt.Errorf("failed to generate random IV: %w", err)
	}
	return iv, nil
}

// encryptAES256CBC encrypts plaintext using AES-256-CBC with the given IV.
// The caller is responsible for providing the IV (random or fixed).
// When prependIV is true the IV is prepended to the ciphertext before base64 encoding.
func encryptAES256CBC(key, iv []byte, plaintext string, prependIV bool) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("failed to create AES cipher: %w", err)
	}

	padded, err := pkcs7Pad([]byte(plaintext), aes.BlockSize)
	if err != nil {
		return "", fmt.Errorf("failed to pad plaintext: %w", err)
	}

	ciphertext := make([]byte, len(padded))
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext, padded)

	if prependIV {
		return base64.StdEncoding.EncodeToString(append(iv, ciphertext...)), nil
	}

	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// pkcs7Pad applies PKCS#7 padding so the plaintext length is a multiple of blockSize.
func pkcs7Pad(data []byte, blockSize int) ([]byte, error) {
	if blockSize <= 0 || blockSize > 255 {
		return nil, fmt.Errorf("invalid block size %d", blockSize)
	}

	padLen := blockSize - len(data)%blockSize
	padded := make([]byte, len(data)+padLen)
	copy(padded, data)

	for i := len(data); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}

	return padded, nil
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
