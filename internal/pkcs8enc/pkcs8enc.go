// Copyright (C) 2026 Vox Pupuli and contributors
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along
// with this program; if not, write to the Free Software Foundation, Inc.,
// 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

// Package pkcs8enc encrypts a private key as openssl reads it: PKCS#8
// EncryptedPrivateKeyInfo (RFC 5958) under PBES2 (RFC 8018), with
// PBKDF2-HMAC-SHA256 and AES-256-CBC.
//
// It is for a key that leaves vx-cadno. A key vx-cadno stores is encrypted in
// the form internal/ca/keyenc.go defines, which only vx-cadno reads. The two
// share the PEM type, which is the standard one for an encrypted PKCS#8 key.
package pkcs8enc

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
)

const (
	iterations = 600000
	saltLen    = 16
	keyLen     = 32

	// maxPassphraseLen is the most openssl takes of a passphrase. It drops the
	// rest, so a key encrypted under a longer one would not open there.
	maxPassphraseLen = 1023
)

var (
	oidPBES2          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidAES256CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

// ErrOtherForm reports a key that Encrypt did not write, which Decrypt cannot
// read under any passphrase.
var ErrOtherForm = errors.New("the key is not in the encrypted form vx-cadno writes for use with openssl")

// encryptedPrivateKeyInfo is EncryptedPrivateKeyInfo with the parameters of the
// one scheme used here in place of the ones the algorithm identifiers leave open.
type encryptedPrivateKeyInfo struct {
	Algorithm struct {
		OID    asn1.ObjectIdentifier
		Params struct {
			KDF struct {
				OID    asn1.ObjectIdentifier
				Params struct {
					Salt       []byte
					Iterations int64
					KeyLength  int64
					PRF        pkix.AlgorithmIdentifier
				}
			}
			Cipher struct {
				OID asn1.ObjectIdentifier
				IV  []byte
			}
		}
	}
	EncryptedData []byte
}

// CheckPassphrase refuses a passphrase that is empty or that openssl would read
// as a different one. Encrypt applies it; a caller that must refuse before doing
// anything else applies it first.
func CheckPassphrase(passphrase []byte) error {
	switch {
	case len(passphrase) == 0:
		return errors.New("the passphrase is empty")
	case len(passphrase) > maxPassphraseLen:
		return fmt.Errorf("the passphrase is longer than %d bytes, the most openssl reads", maxPassphraseLen)
	case bytes.IndexByte(passphrase, 0) >= 0:
		return errors.New("the passphrase contains a NUL byte, where openssl stops reading")
	}
	return nil
}

// Encrypt returns key as PEM, encrypted under passphrase.
func Encrypt(key crypto.Signer, passphrase []byte) ([]byte, error) {
	if err := CheckPassphrase(passphrase); err != nil {
		return nil, err
	}

	plain, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encoding the key as PKCS#8: %w", err)
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	plain = append(plain, bytes.Repeat([]byte{byte(pad)}, pad)...)

	salt, iv := make([]byte, saltLen), make([]byte, aes.BlockSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generating the salt: %w", err)
	}
	if _, err := rand.Read(iv); err != nil {
		return nil, fmt.Errorf("generating the IV: %w", err)
	}
	block, err := newCipher(passphrase, salt)
	if err != nil {
		return nil, err
	}

	var info encryptedPrivateKeyInfo
	info.Algorithm.OID = oidPBES2
	kdf := &info.Algorithm.Params.KDF
	kdf.OID = oidPBKDF2
	kdf.Params.Salt = salt
	kdf.Params.Iterations = iterations
	kdf.Params.KeyLength = keyLen
	kdf.Params.PRF = pkix.AlgorithmIdentifier{Algorithm: oidHMACWithSHA256, Parameters: asn1.NullRawValue}
	info.Algorithm.Params.Cipher.OID = oidAES256CBC
	info.Algorithm.Params.Cipher.IV = iv
	info.EncryptedData = make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(info.EncryptedData, plain)

	der, err := asn1.Marshal(info)
	if err != nil {
		return nil, fmt.Errorf("encoding the encrypted key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der}), nil
}

// Decrypt returns the key in der, the contents of a PEM block Encrypt wrote. It
// reads no other parameters than Encrypt's, so der cannot choose how much work
// the key derivation does.
func Decrypt(der, passphrase []byte) (crypto.Signer, error) {
	var info encryptedPrivateKeyInfo
	rest, err := asn1.Unmarshal(der, &info)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrOtherForm, err)
	}
	kdf, enc := info.Algorithm.Params.KDF, info.Algorithm.Params.Cipher
	if len(rest) != 0 ||
		!info.Algorithm.OID.Equal(oidPBES2) ||
		!kdf.OID.Equal(oidPBKDF2) ||
		len(kdf.Params.Salt) != saltLen ||
		kdf.Params.Iterations != iterations ||
		kdf.Params.KeyLength != keyLen ||
		!kdf.Params.PRF.Algorithm.Equal(oidHMACWithSHA256) ||
		!enc.OID.Equal(oidAES256CBC) ||
		len(enc.IV) != aes.BlockSize ||
		len(info.EncryptedData) == 0 || len(info.EncryptedData)%aes.BlockSize != 0 {
		return nil, ErrOtherForm
	}

	block, err := newCipher(passphrase, kdf.Params.Salt)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(info.EncryptedData))
	cipher.NewCBCDecrypter(block, enc.IV).CryptBlocks(plain, info.EncryptedData)

	// CBC does not authenticate: a wrong passphrase shows as bad padding or, now
	// and then, as a plaintext that is no key.
	errWrong := errors.New("decryption failed (wrong passphrase?)")
	pad := int(plain[len(plain)-1])
	if pad == 0 || pad > aes.BlockSize ||
		!bytes.HasSuffix(plain, bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, errWrong
	}
	key, err := x509.ParsePKCS8PrivateKey(plain[:len(plain)-pad])
	if err != nil {
		return nil, errWrong
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("a %T cannot sign", key)
	}
	return signer, nil
}

// newCipher derives the AES-256 key from passphrase and salt.
func newCipher(passphrase, salt []byte) (cipher.Block, error) {
	key, err := pbkdf2.Key(sha256.New, string(passphrase), salt, iterations, keyLen)
	if err != nil {
		return nil, fmt.Errorf("deriving the encryption key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("creating the cipher: %w", err)
	}
	return block, nil
}
