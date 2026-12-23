package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/magrathean-uk/scopex/internal/authz"
	"github.com/magrathean-uk/scopex/internal/canon"
)

const loginAAD = "scopex-oidc-login/v1"

// loginState is the whole OIDC flow state. It travels in an AES-256-GCM
// cookie (random 96-bit nonce, authenticated expiry), so anonymous login starts
// leave nothing on the server.
type loginState struct {
	V        int    `json:"v"`
	Provider string `json:"provider"`
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	PKCE     string `json:"pkce"`
	Expires  int64  `json:"expires"`
}

func newLoginAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("login cookie key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// loginKey reads the configured key (standard base64 of 32 bytes) or creates a
// random one, which rotates at every restart and cancels flows in progress.
func loginKey(cfg *Config) ([]byte, error) {
	if cfg.LoginKeyFile == "" {
		key := make([]byte, 32)
		_, err := rand.Read(key)
		return key, err
	}
	raw, err := cfg.readSecret("login_key_file", cfg.LoginKeyFile, 256)
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != 32 {
		return nil, errors.New("login cookie key file must hold base64 of 32 bytes")
	}
	return key, nil
}

func (s *Server) sealLogin(x loginState) (string, error) {
	plain, err := canon.Marshal(x)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, s.loginAEAD.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(s.loginAEAD.Seal(nonce, nonce, plain, []byte(loginAAD))), nil
}

func (s *Server) openLogin(value string, now time.Time) (loginState, bool) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	size := s.loginAEAD.NonceSize()
	if err != nil || len(value) > 1024 || len(raw) < size+s.loginAEAD.Overhead() {
		return loginState{}, false
	}
	plain, err := s.loginAEAD.Open(nil, raw[:size], raw[size:], []byte(loginAAD))
	if err != nil {
		return loginState{}, false
	}
	var x loginState
	if canon.Decode(plain, &x) != nil || x.V != 1 || now.Unix() >= x.Expires ||
		!authz.ValidToken(x.State) || !authz.ValidToken(x.Nonce) || !authz.ValidToken(x.PKCE) {
		return loginState{}, false
	}
	return x, true
}

// clientKey groups IPv6 clients by /64, the smallest allocation a single
// subscriber usually controls, for rate limits and anonymous quotas.
func clientKey(address string) string {
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is6() {
		return address
	}
	return netip.PrefixFrom(ip, 64).Masked().String()
}
