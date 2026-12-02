package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
)

var b64 = base64.StdEncoding

// symKey is Bitwarden's AES-256-CBC + HMAC-SHA256 key: 32 bytes of each.
type symKey []byte

func newSymKey(b []byte) (symKey, error) {
	if len(b) != 64 {
		return nil, fmt.Errorf("unsupported key length %d", len(b))
	}
	return symKey(b), nil
}

type kdfParams struct {
	Kdf            int `json:"kdf"`
	KdfIterations  int `json:"kdfIterations"`
	KdfMemory      int `json:"kdfMemory"` // MiB
	KdfParallelism int `json:"kdfParallelism"`
}

// deriveMasterKey returns the key that wraps the user key, and the hash which
// authenticates to the server.
func deriveMasterKey(email, password string, p kdfParams) (wrap symKey, authHash string, err error) {
	var master []byte
	switch p.Kdf {
	case 0:
		// The server chooses these parameters: the lower bounds keep a rogue
		// one from obtaining a hash which is cheap to brute-force.
		if p.KdfIterations < 5000 {
			return nil, "", fmt.Errorf("server asks for a weak PBKDF2 (%d iterations), refusing", p.KdfIterations)
		}
		master = pbkdf2.Key([]byte(password), []byte(email), p.KdfIterations, 32, sha256.New)
	case 1:
		if p.KdfIterations < 2 || p.KdfMemory < 15 || p.KdfParallelism < 1 {
			return nil, "", errors.New("server asks for weak Argon2id parameters, refusing")
		}
		if p.KdfMemory > 1024 || p.KdfParallelism > 16 || p.KdfIterations > 10 {
			return nil, "", errors.New("server asks for unreasonable Argon2id parameters, refusing")
		}
		salt := sha256.Sum256([]byte(email))
		master = argon2.IDKey([]byte(password), salt[:], uint32(p.KdfIterations), uint32(p.KdfMemory)*1024, uint8(p.KdfParallelism), 32)
	default:
		return nil, "", fmt.Errorf("unsupported KDF type %d", p.Kdf)
	}

	wrap = make(symKey, 64)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, master, []byte("enc")), wrap[:32]); err != nil {
		return nil, "", err
	}
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, master, []byte("mac")), wrap[32:]); err != nil {
		return nil, "", err
	}
	return wrap, b64.EncodeToString(pbkdf2.Key(master, []byte(password), 1, 32, sha256.New)), nil
}

func (k symKey) mac(iv, ct []byte) []byte {
	m := hmac.New(sha256.New, k[32:])
	m.Write(iv)
	m.Write(ct)
	return m.Sum(nil)
}

// decrypt opens a "2.iv|ciphertext|mac" string. The unauthenticated legacy
// types are deliberately not supported.
func (k symKey) decrypt(s string) ([]byte, error) {
	body, ok := strings.CutPrefix(s, "2.")
	parts := strings.Split(body, "|")
	if !ok || len(parts) != 3 {
		return nil, errors.New("unsupported encryption type")
	}
	var raw [3][]byte
	for i, p := range parts {
		b, err := b64.DecodeString(p)
		if err != nil {
			return nil, err
		}
		raw[i] = b
	}
	iv, ct, mac := raw[0], raw[1], raw[2]
	if !hmac.Equal(mac, k.mac(iv, ct)) {
		return nil, errors.New("wrong key or corrupted data")
	}
	if len(iv) != aes.BlockSize || len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, errors.New("malformed ciphertext")
	}
	block, err := aes.NewCipher(k[:32])
	if err != nil {
		return nil, err
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, ct)
	pad := int(pt[len(pt)-1])
	if pad == 0 || pad > aes.BlockSize || !bytes.Equal(pt[len(pt)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, errors.New("malformed padding")
	}
	return pt[:len(pt)-pad], nil
}

func (k symKey) encrypt(pt []byte) string {
	block, err := aes.NewCipher(k[:32])
	if err != nil {
		panic(err)
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		panic(err)
	}
	pad := aes.BlockSize - len(pt)%aes.BlockSize
	ct := append(bytes.Clone(pt), bytes.Repeat([]byte{byte(pad)}, pad)...)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, ct)
	return "2." + b64.EncodeToString(iv) + "|" + b64.EncodeToString(ct) + "|" + b64.EncodeToString(k.mac(iv, ct))
}

func (k symKey) unwrapKey(s string) (symKey, error) {
	b, err := k.decrypt(s)
	if err != nil {
		return nil, err
	}
	return newSymKey(b)
}

func parsePrivateKey(der []byte) (*rsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	key, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("account key is not an RSA key")
	}
	return key, nil
}

// unwrapOrgKey opens an organization key, which is wrapped for the account's
// RSA key.
func unwrapOrgKey(priv *rsa.PrivateKey, s string) (symKey, error) {
	typ, body, _ := strings.Cut(s, ".")
	var h hash.Hash
	switch typ {
	case "3":
		h = sha256.New()
	case "4":
		h = sha1.New()
	default:
		return nil, errors.New("unsupported encryption type")
	}
	ct, err := b64.DecodeString(body)
	if err != nil {
		return nil, err
	}
	b, err := rsa.DecryptOAEP(h, nil, priv, ct, nil)
	if err != nil {
		return nil, err
	}
	return newSymKey(b)
}
