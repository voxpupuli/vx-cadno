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

package pkcs8enc_test

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/pkcs8enc"
)

// The structures of RFC 5958 and RFC 8018, spelled out here so that the specs
// do not judge the writer by its own definitions.
type (
	encryptedPrivateKeyInfo struct {
		Algorithm     pkix.AlgorithmIdentifier
		EncryptedData []byte
	}
	pbes2Params struct {
		KeyDerivationFunc pkix.AlgorithmIdentifier
		EncryptionScheme  pkix.AlgorithmIdentifier
	}
	pbkdf2Params struct {
		Salt           []byte
		IterationCount int
		KeyLength      int
		PRF            pkix.AlgorithmIdentifier
	}
)

// parameters is what an encrypted key says about how it was encrypted.
type parameters struct {
	info   encryptedPrivateKeyInfo
	scheme pbes2Params
	kdf    pbkdf2Params
	iv     []byte
}

var _ = Describe("Encrypted PKCS#8", func() {
	const passphrase = "correct horse battery staple"

	var key *ecdsa.PrivateKey

	unmarshal := func(der []byte, into any) {
		GinkgoHelper()
		rest, err := asn1.Unmarshal(der, into)
		Expect(err).NotTo(HaveOccurred())
		Expect(rest).To(BeEmpty())
	}

	marshal := func(value any) []byte {
		GinkgoHelper()
		der, err := asn1.Marshal(value)
		Expect(err).NotTo(HaveOccurred())
		return der
	}

	block := func(keyPEM []byte) *pem.Block {
		GinkgoHelper()
		b, rest := pem.Decode(keyPEM)
		Expect(b).NotTo(BeNil())
		Expect(rest).To(BeEmpty())
		return b
	}

	read := func(der []byte) parameters {
		GinkgoHelper()
		var p parameters
		unmarshal(der, &p.info)
		unmarshal(p.info.Algorithm.Parameters.FullBytes, &p.scheme)
		unmarshal(p.scheme.KeyDerivationFunc.Parameters.FullBytes, &p.kdf)
		unmarshal(p.scheme.EncryptionScheme.Parameters.FullBytes, &p.iv)
		return p
	}

	// write is the inverse of read.
	write := func(p parameters) []byte {
		GinkgoHelper()
		p.scheme.KeyDerivationFunc.Parameters = asn1.RawValue{FullBytes: marshal(p.kdf)}
		p.scheme.EncryptionScheme.Parameters = asn1.RawValue{FullBytes: marshal(p.iv)}
		p.info.Algorithm.Parameters = asn1.RawValue{FullBytes: marshal(p.scheme)}
		return marshal(p.info)
	}

	encrypt := func(k crypto.Signer) []byte {
		GinkgoHelper()
		keyPEM, err := pkcs8enc.Encrypt(k, []byte(passphrase))
		Expect(err).NotTo(HaveOccurred())
		return keyPEM
	}

	BeforeEach(func() {
		var err error
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		Expect(err).NotTo(HaveOccurred())
	})

	It("carries exactly the documented parameters", func() {
		b := block(encrypt(key))
		Expect(b.Type).To(Equal("ENCRYPTED PRIVATE KEY"))
		Expect(b.Headers).To(BeEmpty())

		p := read(b.Bytes)
		Expect(p.info.Algorithm.Algorithm.String()).To(Equal("1.2.840.113549.1.5.13"), "PBES2")
		Expect(p.scheme.KeyDerivationFunc.Algorithm.String()).To(Equal("1.2.840.113549.1.5.12"), "PBKDF2")
		Expect(p.kdf.Salt).To(HaveLen(16))
		Expect(p.kdf.IterationCount).To(Equal(600000))
		Expect(p.kdf.KeyLength).To(Equal(32))
		Expect(p.kdf.PRF.Algorithm.String()).To(Equal("1.2.840.113549.2.9"), "HMAC-SHA256")
		Expect(p.kdf.PRF.Parameters.FullBytes).To(Equal(asn1.NullBytes))
		Expect(p.scheme.EncryptionScheme.Algorithm.String()).To(Equal("2.16.840.1.101.3.4.1.42"), "AES-256-CBC")
		Expect(p.iv).To(HaveLen(16))
	})

	It("holds the key's PKCS#8 DER, padded as PKCS#7", func() {
		p := read(block(encrypt(key)).Bytes)

		derived, err := pbkdf2.Key(sha256.New, passphrase, p.kdf.Salt, p.kdf.IterationCount, p.kdf.KeyLength)
		Expect(err).NotTo(HaveOccurred())
		c, err := aes.NewCipher(derived)
		Expect(err).NotTo(HaveOccurred())
		plain := make([]byte, len(p.info.EncryptedData))
		cipher.NewCBCDecrypter(c, p.iv).CryptBlocks(plain, p.info.EncryptedData)

		want, err := x509.MarshalPKCS8PrivateKey(key)
		Expect(err).NotTo(HaveOccurred())
		pad := aes.BlockSize - len(want)%aes.BlockSize
		Expect(plain).To(Equal(append(want, bytes.Repeat([]byte{byte(pad)}, pad)...)))
	})

	It("draws a new salt and IV each time", func() {
		first, second := read(block(encrypt(key)).Bytes), read(block(encrypt(key)).Bytes)
		Expect(first.kdf.Salt).NotTo(Equal(second.kdf.Salt))
		Expect(first.iv).NotTo(Equal(second.iv))
	})

	DescribeTable("refuses a passphrase it cannot use, or openssl could not",
		func(bad, want string) {
			keyPEM, err := pkcs8enc.Encrypt(key, []byte(bad))
			Expect(err).To(MatchError(ContainSubstring(want)))
			Expect(keyPEM).To(BeNil())
		},
		Entry("empty", "", "empty"),
		Entry("longer than openssl reads", strings.Repeat("a", 1024), "longer than 1023 bytes"),
		Entry("with a NUL byte, where openssl stops", "abc\x00def", "NUL"),
	)

	// The openssl table below covers these too, but skips without openssl.
	DescribeTable("round-trips a key under an unusual passphrase that it accepts",
		func(accepted string) {
			keyPEM, err := pkcs8enc.Encrypt(key, []byte(accepted))
			Expect(err).NotTo(HaveOccurred())
			der := block(keyPEM).Bytes

			got, err := pkcs8enc.Decrypt(der, []byte(accepted))
			Expect(err).NotTo(HaveOccurred())
			Expect(key.Equal(got)).To(BeTrue())

			_, err = pkcs8enc.Decrypt(der, []byte(accepted[:len(accepted)-1]))
			Expect(err).To(HaveOccurred(), "the last byte must count")
		},
		Entry("the longest", strings.Repeat("a", 1023)),
		Entry("ending in a space", "passphrase "),
		Entry("ending in a byte that is not ASCII", "passphrasé"),
	)

	DescribeTable("is read by openssl under its passphrase and no other",
		func(newKey func() (crypto.Signer, error), passphrase string) {
			openssl, err := exec.LookPath("openssl")
			if err != nil {
				Skip("openssl is not on PATH")
			}
			signer, err := newKey()
			Expect(err).NotTo(HaveOccurred())
			keyPEM, err := pkcs8enc.Encrypt(signer, []byte(passphrase))
			Expect(err).NotTo(HaveOccurred())

			dir := GinkgoT().TempDir()
			file := func(name, content string) string {
				path := filepath.Join(dir, name)
				Expect(os.WriteFile(path, []byte(content), 0o600)).To(Succeed())
				return path
			}
			keyFile := file("key.pem", string(keyPEM))
			public := func(passphraseFile string) ([]byte, error) {
				return exec.Command(openssl, "pkey", "-in", keyFile,
					"-passin", "file:"+passphraseFile, "-pubout", "-outform", "DER").Output()
			}

			got, err := public(file("right", passphrase+"\n"))
			Expect(err).NotTo(HaveOccurred())
			want, err := x509.MarshalPKIXPublicKey(signer.Public())
			Expect(err).NotTo(HaveOccurred())
			Expect(got).To(Equal(want))

			_, err = public(file("wrong", "not "+passphrase[1:]+"\n"))
			Expect(err).To(HaveOccurred())
		},
		Entry("an ECDSA key", func() (crypto.Signer, error) {
			return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		}, passphrase),
		Entry("an RSA key", func() (crypto.Signer, error) { return rsa.GenerateKey(rand.Reader, 2048) }, passphrase),
		Entry("the longest passphrase accepted", func() (crypto.Signer, error) {
			return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		}, strings.Repeat("a", 1023)),
		Entry("a passphrase ending in a space, not ASCII", func() (crypto.Signer, error) {
			return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		}, "pässphrase "),
	)

	Describe("decrypting", func() {
		It("returns the key", func() {
			got, err := pkcs8enc.Decrypt(block(encrypt(key)).Bytes, []byte(passphrase))
			Expect(err).NotTo(HaveOccurred())
			Expect(key.Equal(got)).To(BeTrue())
		})

		It("fails under another passphrase", func() {
			got, err := pkcs8enc.Decrypt(block(encrypt(key)).Bytes, []byte("another"))
			Expect(err).To(MatchError(ContainSubstring("wrong passphrase")))
			Expect(got).To(BeNil())
		})

		DescribeTable("refuses anything but the form Encrypt writes",
			func(change func(p *parameters)) {
				p := read(block(encrypt(key)).Bytes)
				change(&p)
				got, err := pkcs8enc.Decrypt(write(p), []byte(passphrase))
				Expect(err).To(MatchError(ContainSubstring("not in the encrypted form vx-cadno writes")))
				Expect(got).To(BeNil())
			},
			Entry("another scheme", func(p *parameters) { p.info.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 3} }),
			Entry("another key derivation", func(p *parameters) {
				p.scheme.KeyDerivationFunc.Algorithm = asn1.ObjectIdentifier{1, 2, 3}
			}),
			Entry("another PRF", func(p *parameters) { p.kdf.PRF.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7} }),
			Entry("another cipher", func(p *parameters) {
				p.scheme.EncryptionScheme.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
			}),
			Entry("fewer iterations", func(p *parameters) { p.kdf.IterationCount = 1 }),
			Entry("a huge iteration count", func(p *parameters) { p.kdf.IterationCount = 1 << 40 }),
			Entry("another key length", func(p *parameters) { p.kdf.KeyLength = 16 }),
			Entry("a short salt", func(p *parameters) { p.kdf.Salt = p.kdf.Salt[:8] }),
			Entry("a short IV", func(p *parameters) { p.iv = p.iv[:8] }),
			Entry("a partial cipher block", func(p *parameters) { p.info.EncryptedData = p.info.EncryptedData[1:] }),
			Entry("no ciphertext", func(p *parameters) { p.info.EncryptedData = nil }),
		)

		DescribeTable("refuses malformed DER",
			func(der func(good []byte) []byte) {
				_, err := pkcs8enc.Decrypt(der(block(encrypt(key)).Bytes), []byte(passphrase))
				Expect(err).To(MatchError(ContainSubstring("not in the encrypted form vx-cadno writes")))
			},
			Entry("nothing", func([]byte) []byte { return nil }),
			Entry("cut short", func(good []byte) []byte { return good[:len(good)-1] }),
			Entry("trailing bytes", func(good []byte) []byte { return append(good, 0) }),
		)
	})
})
