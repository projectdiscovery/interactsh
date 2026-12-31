package storage

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"strings"
	"unicode"
)

// maxRSAKeyBits is the largest RSA modulus accepted at registration. The server
// performs one RSA-OAEP encryption with the client's key, and the cost of that
// operation grows with the square of the modulus size.
const maxRSAKeyBits = 8192

// ParseB64RSAPublicKeyFromPEM parses a base64 encoded rsa pem to a public key structure
func ParseB64RSAPublicKeyFromPEM(pubPEM string) (*rsa.PublicKey, error) {
	decoded, err := base64.StdEncoding.DecodeString(pubPEM)
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(decoded)
	if block == nil {
		return nil, errors.New("failed to parse PEM block containing the key")
	}

	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}

	switch pub := pub.(type) {
	case *rsa.PublicKey:
		if pub.N.BitLen() > maxRSAKeyBits {
			return nil, errors.New("rsa key is too large")
		}
		return pub, nil
	default:
		break // fall through
	}
	return nil, errors.New("key type is not RSA")
}

// maxEncryptMessageSize bounds the plaintext accepted by AESEncrypt. It guards
// the size computations below against integer overflow; interaction payloads are
// orders of magnitude smaller than this in practice.
const maxEncryptMessageSize = 256 << 20 // 256 MiB

// AESEncrypt encrypts a message using AES and puts IV at the beginning of ciphertext.
func AESEncrypt(key []byte, message []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	if len(message) > maxEncryptMessageSize {
		return "", errors.New("message too large to encrypt")
	}
	// It's common to put IV at the beginning of the ciphertext.
	cipherText := make([]byte, aes.BlockSize+len(message))
	iv := cipherText[:aes.BlockSize]
	if _, err = io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}
	stream := cipher.NewCTR(block, iv)
	stream.XORKeyStream(cipherText[aes.BlockSize:], message)
	encMessage := make([]byte, base64.StdEncoding.EncodedLen(len(cipherText)))
	base64.StdEncoding.Encode(encMessage, cipherText)
	return string(encMessage), nil
}

func AppendMany(sep string, slices ...[]byte) []byte {
	var final [][]byte
	for _, slice := range slices {
		if len(slice) == 0 {
			continue
		}
		final = append(final, slice)
	}
	return bytes.Join(final, []byte(sep))
}

// secretMatches reports whether secret matches the stored secret of a
// correlation-id, ignoring case like strings.EqualFold. Shared buckets created
// by SetID (root-tld domains, the server token) have no secret, and an empty
// secret never matches, so they cannot be polled, deregistered or uploaded to
// by a client.
//
// It hashes the folded secrets and compares the digests in constant time, so
// the time taken does not show how much of a guess was right. strings.EqualFold
// stops at the first difference.
func secretMatches(stored, secret string) bool {
	if stored == "" || secret == "" {
		return false
	}

	storedDigest := sha256.Sum256([]byte(foldSecret(stored)))
	secretDigest := sha256.Sum256([]byte(foldSecret(secret)))

	return subtle.ConstantTimeCompare(storedDigest[:], secretDigest[:]) == 1
}

// foldSecret maps each rune of secret to the smallest rune of its case-folding
// orbit, so two strings fold equally exactly when strings.EqualFold accepts
// them. Invalid UTF-8 becomes U+FFFD, as EqualFold reads it.
func foldSecret(secret string) string {
	return strings.Map(func(r rune) rune {
		smallest := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			smallest = min(smallest, f)
		}

		return smallest
	}, secret)
}
