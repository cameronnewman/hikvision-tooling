package isapi

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// Activation of a factory-fresh ("inactive") device over ISAPI.
//
// Current firmware (tested on IPC-T289H-MU V5.7.18) rejects the plain-text
// SADP "activate" command; it expects the password through this exchange:
//
//  1. POST /ISAPI/Security/challenge with the client's RSA-1024 modulus, as
//     base64(lower-case hex).
//  2. The device answers with a random 32-hex-character session key,
//     RSA-PKCS#1 v1.5 encrypted to that public key, as base64(hex).
//  3. The client AES-128-ECB encrypts (first 16 chars of the session key) ||
//     (password zero-padded to 16 bytes) with the hex-decoded session key, and
//     PUTs base64(lower-case hex) of the ciphertext to /ISAPI/System/activate.
//
// The flow follows github.com/xunlbz/hikvision (auto_active.py). The client
// sends nothing secret until the decrypted session key has the expected
// shape, so a protocol mismatch fails before a password is set.

// Password length limits Hikvision enforces for the admin account.
const (
	MinPasswordLen = 8
	MaxPasswordLen = 16
)

// ErrBadSessionKey means the challenge decrypted to something other than a
// 32-character hex session key; the password was not sent.
var ErrBadSessionKey = errors.New("isapi: challenge did not yield a 32-hex-char session key; password not sent")

var sessionKeyRE = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// rsaKeyBits is the key size devices expect in the challenge.
const rsaKeyBits = 1024

// randReader is swappable for tests.
var randReader = rand.Reader

// Activated reports whether the device has an admin password set. It calls
// GET /SDK/activateStatus, which needs no authentication.
func (c *Client) Activated(ctx context.Context) (bool, error) {
	body, err := c.do(ctx, http.MethodGet, "/SDK/activateStatus", nil)
	if err != nil {
		return false, err
	}
	switch strings.TrimSpace(xmlTag(body, "Activated")) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("isapi: activateStatus: unexpected response: %s", truncate(body, 200))
	}
}

// Activate sets the admin password on an inactive device.
func (c *Client) Activate(ctx context.Context, password string) error {
	if n := len(password); n < MinPasswordLen || n > MaxPasswordLen {
		return fmt.Errorf("isapi: password must be %d-%d characters, got %d", MinPasswordLen, MaxPasswordLen, n)
	}
	key, err := rsa.GenerateKey(randReader, rsaKeyBits)
	if err != nil {
		return fmt.Errorf("isapi: generate RSA key: %w", err)
	}
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><PublicKey><key>%s</key></PublicKey>`, encodeHexB64(key.N.FillBytes(make([]byte, rsaKeyBits/8))))
	resp, err := c.do(ctx, http.MethodPost, "/ISAPI/Security/challenge", []byte(body))
	if err != nil {
		return fmt.Errorf("isapi: challenge: %w", err)
	}
	sessionKey, err := decodeChallenge(key, xmlTag(resp, "key"))
	if err != nil {
		return err
	}
	payload, err := encryptPassword(sessionKey, password)
	if err != nil {
		return err
	}
	activate := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><ActivateInfo><password>%s</password></ActivateInfo>`, payload)
	if _, err := c.do(ctx, http.MethodPut, "/ISAPI/System/activate", []byte(activate)); err != nil {
		return fmt.Errorf("isapi: activate: %w", err)
	}
	return nil
}

// decodeChallenge recovers the session key from the device's challenge answer.
func decodeChallenge(key *rsa.PrivateKey, answer string) (string, error) {
	answer = strings.TrimSpace(answer)
	if answer == "" {
		return "", errors.New("isapi: challenge response has no <key>")
	}
	blob, err := decodeHexB64(answer)
	if err != nil {
		return "", fmt.Errorf("isapi: challenge key encoding: %w", err)
	}
	plain, err := rsa.DecryptPKCS1v15(nil, key, blob) //nolint:staticcheck // device protocol mandates PKCS#1 v1.5
	if err != nil {
		return "", fmt.Errorf("isapi: decrypt challenge: %w", err)
	}
	s := string(plain)
	if !sessionKeyRE.MatchString(s) {
		return "", ErrBadSessionKey
	}
	return s, nil
}

// encryptPassword builds the activate payload from a session key.
func encryptPassword(sessionKey, password string) (string, error) {
	k, err := hex.DecodeString(sessionKey)
	if err != nil {
		return "", fmt.Errorf("isapi: session key: %w", err)
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return "", fmt.Errorf("isapi: AES key: %w", err)
	}
	plain := append([]byte(sessionKey[:16]), zeroPad([]byte(password), aes.BlockSize)...)
	out := make([]byte, len(plain))
	for i := 0; i < len(plain); i += aes.BlockSize { // ECB: the device protocol, not a choice
		block.Encrypt(out[i:i+aes.BlockSize], plain[i:i+aes.BlockSize])
	}
	return encodeHexB64(out), nil
}

func zeroPad(b []byte, size int) []byte {
	if r := len(b) % size; r != 0 || len(b) == 0 {
		b = append(b, make([]byte, size-r)...)
	}
	return b
}

// encodeHexB64 is base64(lower-case hex(b)), the encoding the device uses.
func encodeHexB64(b []byte) string {
	return base64.StdEncoding.EncodeToString([]byte(hex.EncodeToString(b)))
}

func decodeHexB64(s string) ([]byte, error) {
	h, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(strings.ToLower(string(h)))
}

// SetDHCP switches network interface 1 to DHCP. It reports whether the
// device says a reboot is needed for the change to apply.
func (c *Client) SetDHCP(ctx context.Context) (rebootRequired bool, err error) {
	const path = "/ISAPI/System/Network/interfaces/1/ipAddress"
	cur, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return false, fmt.Errorf("isapi: read ipAddress: %w", err)
	}
	if strings.TrimSpace(xmlTag(cur, "addressingType")) == "dynamic" {
		return false, nil
	}
	next := addressingTypeRE.ReplaceAll(cur, []byte("<addressingType>dynamic</addressingType>"))
	if bytes.Equal(next, cur) {
		return false, errors.New("isapi: ipAddress has no <addressingType>")
	}
	resp, err := c.do(ctx, http.MethodPut, path, next)
	if err != nil {
		return false, fmt.Errorf("isapi: write ipAddress: %w", err)
	}
	return xmlTag(resp, "subStatusCode") == "rebootRequired", nil
}

var addressingTypeRE = regexp.MustCompile(`<addressingType>[^<]*</addressingType>`)

// AddressingType returns "static" or "dynamic" for interface 1.
func (c *Client) AddressingType(ctx context.Context) (string, error) {
	cur, err := c.do(ctx, http.MethodGet, "/ISAPI/System/Network/interfaces/1/ipAddress", nil)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(xmlTag(cur, "addressingType")), nil
}

// Reboot asks the device to restart.
func (c *Client) Reboot(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodPut, "/ISAPI/System/reboot", nil)
	return err
}

// do sends one request and returns the body of a 2xx response.
func (c *Client) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	var rdr io.Reader = http.NoBody
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rdr)
	if err != nil {
		return nil, fmt.Errorf("isapi: build request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/xml")
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("isapi: read body: %w", err)
	}
	if err := statusError(resp.StatusCode, b); err != nil {
		return nil, err
	}
	return b, nil
}

// xmlTag returns the text of the first <name>...</name> element, or "".
// ISAPI responses use a default namespace that encoding/xml handles poorly
// for these one-field reads.
func xmlTag(b []byte, name string) string {
	s := string(b)
	open, closeTag := "<"+name+">", "</"+name+">"
	i := strings.Index(s, open)
	if i < 0 {
		return ""
	}
	s = s[i+len(open):]
	j := strings.Index(s, closeTag)
	if j < 0 {
		return ""
	}
	return s[:j]
}
