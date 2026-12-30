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

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"golang.org/x/crypto/argon2"

	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/pkcs8enc"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

// runExportRootKey executes export-root-key with args, returning its stderr.
func runExportRootKey(args ...string) (string, error) {
	root := newRootCmd()
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetArgs(append([]string{"export-root-key"}, args...))
	err := root.Execute()
	Expect(out.String()).To(BeEmpty(), "everything goes to stderr")
	return errOut.String(), err
}

// opensslEncrypted stands in for a key openssl encrypted: the PEM type
// vx-cadno's own envelope has, over an encrypted PKCS#8 key, which starts with a
// DER SEQUENCE rather than the envelope's version byte.
func opensslEncrypted() []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type: "ENCRYPTED PRIVATE KEY", Bytes: append([]byte{0x30}, make([]byte, 128)...),
	})
}

// truncatedEnvelope is the start of vx-cadno's own envelope: its version byte,
// and too little after it to hold a key.
func truncatedEnvelope() []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type: ca.EncryptedPEMType, Bytes: append([]byte{0x01}, make([]byte, 20)...),
	})
}

// envelopeWithoutKey is vx-cadno's own envelope as internal/ca writes it, opened
// by passphrase and holding something that is not a private key.
func envelopeWithoutKey(passphrase string) []byte {
	GinkgoHelper()
	salt, nonce := make([]byte, 32), make([]byte, 12)
	block, err := aes.NewCipher(argon2.IDKey([]byte(passphrase), salt, 3, 64*1024, 4, 32))
	Expect(err).NotTo(HaveOccurred())
	gcm, err := cipher.NewGCM(block)
	Expect(err).NotTo(HaveOccurred())
	envelope := slices.Concat([]byte{0x01}, salt, nonce, gcm.Seal(nil, nonce, []byte("not a private key"), nil))
	return pem.EncodeToMemory(&pem.Block{Type: ca.EncryptedPEMType, Bytes: envelope})
}

var _ = Describe("vx-cadno export-root-key", func() {
	const pinned = "ca_key_algo: ecdsa\nca_key_size: 256\n"

	var (
		ctx                context.Context
		caDir, outDir, cfg string
		store              *storage.StorageService
		outFile            string
	)

	writeConfig := func(extra string) {
		GinkgoHelper()
		Expect(os.WriteFile(cfg, []byte(pinned+extra), 0o600)).To(Succeed())
	}

	// bootstrap creates a two-tier store in dir, both keys encrypted under
	// passphraseFile when it is set.
	bootstrap := func(dir, passphraseFile string) *storage.StorageService {
		GinkgoHelper()
		s := storage.New(dir)
		c := ca.New(s, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		c.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		if passphraseFile != "" {
			c.EncryptCAKey = true
			c.KeyPassphrase = ca.KeyPassphraseConfig{PassphraseFile: passphraseFile}
		}
		Expect(c.Init(ctx)).To(Succeed())
		return s
	}

	passphraseFile := func(passphrase string) string {
		GinkgoHelper()
		path := filepath.Join(GinkgoT().TempDir(), "passphrase")
		Expect(os.WriteFile(path, []byte(passphrase), 0o600)).To(Succeed())
		return path
	}

	storedKey := func() []byte {
		GinkgoHelper()
		keyPEM, err := store.GetCARootKey(ctx)
		Expect(err).NotTo(HaveOccurred())
		return keyPEM
	}

	expectKeyStored := func(want []byte) {
		GinkgoHelper()
		Expect(storedKey()).To(Equal(want))
	}

	bundle := func() []*x509.Certificate {
		GinkgoHelper()
		bundlePEM, err := store.GetCACert(ctx)
		Expect(err).NotTo(HaveOccurred())
		certs, err := ca.ParseCABundle(bundlePEM)
		Expect(err).NotTo(HaveOccurred())
		return certs
	}

	rootCRL := func() *x509.RevocationList {
		GinkgoHelper()
		blob, err := store.GetCRL(ctx)
		Expect(err).NotTo(HaveOccurred())
		chain, err := ca.DecodeCRLChain(blob)
		Expect(err).NotTo(HaveOccurred())
		root := bundle()[1]
		for _, crl := range chain {
			if crl.CheckSignatureFrom(root) == nil {
				return crl
			}
		}
		Fail("no root CRL is published")
		return nil
	}

	publicFingerprint := func(pub crypto.PublicKey) string {
		GinkgoHelper()
		der, err := x509.MarshalPKIXPublicKey(pub)
		Expect(err).NotTo(HaveOccurred())
		sum := sha256.Sum256(der)
		return hex.EncodeToString(sum[:])
	}

	blobFingerprint := func(blob []byte) string {
		sum := sha256.Sum256(blob)
		return hex.EncodeToString(sum[:])
	}

	// copyKey runs the first step in plaintext and expects it to succeed.
	copyKey := func() string {
		GinkgoHelper()
		out, err := runExportRootKey("--out", outFile, "--unencrypted")
		Expect(err).NotTo(HaveOccurred(), out)
		return out
	}

	// copied returns the public key of the copy at outFile, which must be a
	// PKCS#8 key at 0600: encrypted under passphrase, or in plaintext if that is
	// empty.
	copied := func(passphrase string) crypto.PublicKey {
		GinkgoHelper()
		info, err := os.Stat(outFile)
		Expect(err).NotTo(HaveOccurred())
		Expect(info.Mode().Perm()).To(Equal(os.FileMode(0o600)))
		data, err := os.ReadFile(outFile)
		Expect(err).NotTo(HaveOccurred())
		block, rest := pem.Decode(data)
		Expect(block).NotTo(BeNil())
		Expect(rest).To(BeEmpty())
		if passphrase != "" {
			Expect(block.Type).To(Equal("ENCRYPTED PRIVATE KEY"))
			key, err := pkcs8enc.Decrypt(block.Bytes, []byte(passphrase))
			Expect(err).NotTo(HaveOccurred())
			return key.Public()
		}
		Expect(block.Type).To(Equal("PRIVATE KEY"))
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		signer, ok := key.(crypto.Signer)
		Expect(ok).To(BeTrue())
		return signer.Public()
	}

	expectRootKeyCopied := func(passphrase string) {
		GinkgoHelper()
		Expect(publicFingerprint(copied(passphrase))).To(Equal(publicFingerprint(bundle()[1].PublicKey)))
	}

	const atRest = "s3cret-at-rest"

	// encryptedStore replaces the store with one whose keys are encrypted, and
	// returns the CA key passphrase file.
	encryptedStore := func() string {
		GinkgoHelper()
		passphrase := passphraseFile(atRest)
		caDir = GinkgoT().TempDir()
		setEnv("VX_CADNO_CADIR", caDir)
		writeConfig("encrypt_ca_key: true\nca_key_passphrase_file: " + passphrase + "\n")
		store = bootstrap(caDir, passphrase)
		return passphrase
	}

	// moveKeysOutside moves both keys out of the cadir, as ca_key_file places
	// them, and returns the root key's new path.
	moveKeysOutside := func() string {
		GinkgoHelper()
		keyDir, err := filepath.EvalSymlinks(GinkgoT().TempDir())
		Expect(err).NotTo(HaveOccurred())
		for _, name := range []string{"ca_key.pem", "root_key.pem"} {
			Expect(os.Rename(filepath.Join(caDir, name), filepath.Join(keyDir, name))).To(Succeed())
		}
		writeConfig("ca_key_file: " + filepath.Join(keyDir, "ca_key.pem") + "\n")
		return filepath.Join(keyDir, "root_key.pem")
	}

	deleteKey := func(fingerprint string) (string, error) {
		return runExportRootKey("--delete-stored", "--fingerprint", fingerprint)
	}

	expectNotWritten := func() {
		GinkgoHelper()
		_, err := os.Lstat(outFile)
		Expect(err).To(MatchError(fs.ErrNotExist))
	}

	BeforeEach(func() {
		ctx = context.Background()
		var err error
		caDir, err = filepath.EvalSymlinks(GinkgoT().TempDir())
		Expect(err).NotTo(HaveOccurred())
		outDir, err = filepath.EvalSymlinks(GinkgoT().TempDir())
		Expect(err).NotTo(HaveOccurred())
		outFile = filepath.Join(outDir, "root_key.pem")
		cfg = filepath.Join(GinkgoT().TempDir(), "config.yaml")
		writeConfig("")
		setEnv(configEnvVar, cfg)
		clearServerEnv()
		setEnv("VX_CADNO_CADIR", caDir)
		store = bootstrap(caDir, "")
	})

	DescribeTable("validates its flags before touching anything",
		func(want string, args ...string) {
			before := storedKey()
			_, err := runExportRootKey(args...)
			Expect(err).To(MatchError(ContainSubstring(want)))
			expectKeyStored(before)
		},
		Entry("neither mode", "one of --out or --delete-stored is required"),
		Entry("both modes", "cannot be combined", "--out", "x", "--delete-stored", "--fingerprint", "ab"),
		Entry("a delete without a fingerprint", "--delete-stored requires --fingerprint", "--delete-stored"),
		Entry("a fingerprint without a delete", "--fingerprint only applies to --delete-stored",
			"--out", "x", "--fingerprint", "ab"),
		Entry("an empty --out", "one of --out or --delete-stored is required", "--out", ""),
		Entry("a passphrase file with a delete", "only apply to --out",
			"--delete-stored", "--fingerprint", "ab", "--out-passphrase-file", "x"),
		Entry("--unencrypted with a delete", "only apply to --out",
			"--delete-stored", "--fingerprint", "ab", "--unencrypted"),
	)

	Describe("copying", func() {
		It("writes the stored key at 0600, publishes a fresh root CRL and says how to delete", func() {
			before := storedKey()
			number := rootCRL().Number

			out := copyKey()

			expectRootKeyCopied("")
			expectKeyStored(before)

			crl := rootCRL()
			Expect(crl.Number.Cmp(number)).To(Equal(1))
			Expect(crl.NextUpdate).To(BeTemporally("~", time.Now().Add(ca.RootCRLValidity), time.Hour))

			fingerprint := publicFingerprint(bundle()[1].PublicKey)
			Expect(out).To(And(
				ContainSubstring("Fingerprint (SHA-256 of the public key): "+fingerprint),
				ContainSubstring("runs until "+crl.NextUpdate.UTC().Format(time.RFC3339)),
				ContainSubstring("vx-cadno export-root-key --delete-stored --fingerprint "+fingerprint),
				ContainSubstring("Using config file: "+cfg),
			))
		})

		It("repeats the flags it was given in the delete command", func() {
			out, err := runExportRootKey("--config", cfg, "--cadir", caDir, "--out", outFile, "--unencrypted")
			Expect(err).NotTo(HaveOccurred())
			Expect(out).To(ContainSubstring("vx-cadno export-root-key --config " + shellQuote(cfg) +
				" --cadir " + shellQuote(caDir) + " --delete-stored --fingerprint "))
		})

		DescribeTable("refuses anything but one choice of form, writing nothing",
			func(want string, args func() []string) {
				before := storedKey()
				number := rootCRL().Number

				_, err := runExportRootKey(append([]string{"--out", outFile}, args()...)...)

				Expect(err).To(MatchError(And(ContainSubstring("--out-passphrase-file"), ContainSubstring(want))))
				Expect(err).NotTo(MatchError(ContainSubstring("secret")))
				expectNotWritten()
				expectKeyStored(before)
				Expect(rootCRL().Number).To(Equal(number))
			},
			Entry("neither", "or --unencrypted", func() []string { return nil }),
			Entry("both", "or --unencrypted", func() []string {
				return []string{"--unencrypted", "--out-passphrase-file", passphraseFile("secret")}
			}),
			Entry("an empty passphrase file", "is empty", func() []string {
				return []string{"--out-passphrase-file", passphraseFile("")}
			}),
			Entry("a missing passphrase file", "no such file", func() []string {
				return []string{"--out-passphrase-file", filepath.Join(outDir, "missing")}
			}),
			Entry("an empty passphrase file name", "no such file", func() []string {
				return []string{"--out-passphrase-file", ""}
			}),
			Entry("a passphrase openssl cannot read", "longer than", func() []string {
				return []string{"--out-passphrase-file", passphraseFile(strings.Repeat("secret", 200))}
			}),
			Entry("a passphrase file in CRLF, which openssl reads otherwise", "remove the carriage return",
				func() []string { return []string{"--out-passphrase-file", passphraseFile("secret\r\n")} }),
			Entry("the CA key passphrase, from its file", "is the CA key passphrase", func() []string {
				writeConfig("ca_key_passphrase_file: " + passphraseFile("secret") + "\n")
				return []string{"--out-passphrase-file", passphraseFile("secret\n")}
			}),
			Entry("the CA key passphrase, from the environment", "is the CA key passphrase", func() []string {
				setEnv(ca.DefaultPassphraseEnvVar, "secret")
				return []string{"--out-passphrase-file", passphraseFile("secret\n")}
			}),
		)

		It("refuses when no root key is stored", func() {
			Expect(store.DeleteCARootKey(ctx)).To(Succeed())

			_, err := runExportRootKey("--out", outFile, "--unencrypted")
			Expect(err).To(MatchError(ContainSubstring("no root key is stored")))
			expectNotWritten()
		})

		It("succeeds again onto its own output", func() {
			copyKey()
			out := copyKey()
			Expect(out).To(ContainSubstring("already holds the stored root key"))
			expectRootKeyCopied("")
		})

		It("warns when the file it accepts can be read by others", func() {
			copyKey()
			Expect(os.Chmod(outFile, 0o644)).To(Succeed())
			Expect(copyKey()).To(ContainSubstring("Warning: " + `"` + outFile + `"` + " has mode 0644"))
		})

		It("refuses a different existing file and leaves it and the CRL alone", func() {
			Expect(os.WriteFile(outFile, []byte("something else"), 0o600)).To(Succeed())
			number := rootCRL().Number

			_, err := runExportRootKey("--out", outFile, "--unencrypted")
			Expect(err).To(MatchError(ContainSubstring("already exists and does not hold the stored root key")))
			Expect(os.ReadFile(outFile)).To(Equal([]byte("something else")))
			Expect(rootCRL().Number).To(Equal(number))
		})

		// A link to the stored key holds the right bytes, and accepting it
		// would leave the delete step destroying the only copy.
		It("refuses a symlink, even one to the stored key", func() {
			Expect(os.Symlink(store.CARootKeyPath(), outFile)).To(Succeed())

			_, err := runExportRootKey("--out", outFile, "--unencrypted")
			Expect(err).To(MatchError(ContainSubstring("is not a regular file")))
		})

		// Accepting the key's own path, by any name, would make the delete step
		// destroy the only copy.
		It("refuses the stored key's own path when it is outside the cadir", func() {
			before := storedKey()
			keyPath := moveKeysOutside()

			_, err := runExportRootKey("--out", keyPath, "--unencrypted")

			Expect(err).To(MatchError(ContainSubstring("is where the root key is stored")))
			Expect(os.ReadFile(keyPath)).To(Equal(before))
		})

		It("refuses a hard link to the stored key", func() {
			before := storedKey()
			Expect(os.Link(store.CARootKeyPath(), outFile)).To(Succeed())

			_, err := runExportRootKey("--out", outFile, "--unencrypted")

			Expect(err).To(MatchError(ContainSubstring("is where the root key is stored")))
			expectKeyStored(before)
		})

		DescribeTable("refuses a path inside the store's directory",
			func(out func() string) {
				_, err := runExportRootKey("--out", out(), "--unencrypted")
				Expect(err).To(MatchError(ContainSubstring("is inside the store directory")))
			},
			Entry("directly", func() string { return filepath.Join(caDir, "copy.pem") }),
			Entry("onto the stored key", func() string { return store.CARootKeyPath() }),
			Entry("through a symlink", func() string {
				link := filepath.Join(outDir, "link")
				Expect(os.Symlink(caDir, link)).To(Succeed())
				return filepath.Join(link, "copy.pem")
			}),
			Entry("through ..", func() string {
				Expect(os.Symlink(filepath.Join(caDir, "signed"), filepath.Join(outDir, "signed"))).To(Succeed())
				return outDir + "/signed/../copy.pem"
			}),
		)

		// Loading the store seeds what is missing, so a refused run must be
		// refused before that.
		DescribeTable("judges --out before loading the store",
			func(out func() string) {
				Expect(os.Remove(store.CRLPath())).To(Succeed())

				_, err := runExportRootKey("--out", out(), "--unencrypted")

				Expect(err).To(HaveOccurred())
				Expect(store.CRLPath()).NotTo(BeAnExistingFile())
			},
			Entry("inside the store's directory", func() string { return filepath.Join(caDir, "copy.pem") }),
			Entry("an existing file holding something else", func() string {
				Expect(os.WriteFile(outFile, []byte("something else"), 0o600)).To(Succeed())
				return outFile
			}),
		)

		It("logs a copy only when it wrote one", func() {
			logFile := filepath.Join(GinkgoT().TempDir(), "ca.log")
			Expect(os.WriteFile(logFile, nil, 0o600)).To(Succeed())
			writeConfig("logfile: " + logFile + "\n")

			copyKey()
			copyKey()

			logged, err := os.ReadFile(logFile)
			Expect(err).NotTo(HaveOccurred())
			Expect(strings.Count(string(logged), `"msg":"Copied the root key"`)).To(Equal(1))
			Expect(strings.Count(string(logged),
				`"msg":"--out already holds the root key, so nothing was written"`)).To(Equal(1))
		})

		// The CRL number decides which root CRL is newest, as it does where
		// vx-cadno maintains it; ThisUpdate here says the opposite.
		It("reports the expiry of the highest-numbered root CRL", func() {
			writeConfig("crl_chain:\n  file: " + filepath.Join(outDir, "chain.pem") + "\n")
			block, _ := pem.Decode(storedKey())
			rootKey, err := x509.ParseECPrivateKey(block.Bytes)
			Expect(err).NotTo(HaveOccurred())
			root := bundle()[1]
			blob, err := store.GetCRL(ctx)
			Expect(err).NotTo(HaveOccurred())
			chain, err := ca.DecodeCRLChain(blob)
			Expect(err).NotTo(HaveOccurred())
			published := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: chain[0].Raw})
			rootCRLNumbered := func(number int64, thisUpdate, nextUpdate time.Time) {
				der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
					Number: big.NewInt(number), ThisUpdate: thisUpdate, NextUpdate: nextUpdate,
				}, root, rootKey)
				Expect(err).NotTo(HaveOccurred())
				published = append(published, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})...)
			}
			newest := time.Now().Add(100 * 24 * time.Hour)
			rootCRLNumbered(9, time.Now().Add(-48*time.Hour), newest)
			rootCRLNumbered(3, time.Now().Add(-time.Hour), time.Now().Add(200*24*time.Hour))
			Expect(store.UpdateCRL(ctx, published)).To(Succeed())

			Expect(copyKey()).To(ContainSubstring("the published one runs until " +
				newest.UTC().Format(time.RFC3339)))
		})

		It("refuses a directory that does not exist", func() {
			_, err := runExportRootKey("--out", filepath.Join(outDir, "missing", "key.pem"), "--unencrypted")
			Expect(err).To(MatchError(ContainSubstring("the directory for --out must already exist")))
		})

		It("leaves no file behind when it cannot write one", func() {
			if os.Geteuid() == 0 {
				Skip("root ignores directory permissions")
			}
			Expect(os.Chmod(outDir, 0o500)).To(Succeed())
			DeferCleanup(func() { Expect(os.Chmod(outDir, 0o700)).To(Succeed()) })

			_, err := runExportRootKey("--out", outFile, "--unencrypted")
			Expect(err).To(MatchError(And(
				ContainSubstring("writing the root key"), ContainSubstring("still stored"))))
			expectNotWritten()
		})

		// ownCRLOnly removes the root certificate's CRL from the published chain.
		ownCRLOnly := func() []byte {
			GinkgoHelper()
			blob, err := store.GetCRL(ctx)
			Expect(err).NotTo(HaveOccurred())
			chain, err := ca.DecodeCRLChain(blob)
			Expect(err).NotTo(HaveOccurred())
			own := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: chain[0].Raw})
			Expect(store.UpdateCRL(ctx, own)).To(Succeed())
			return own
		}

		// The key is what signs the missing CRL, and on a database backend this
		// command is the only way to get it.
		It("copies the key, warns and creates no CRL when none is published for the root certificate", func() {
			own := ownCRLOnly()

			out := copyKey()

			expectRootKeyCopied("")
			Expect(store.GetCRL(ctx)).To(Equal(own))
			Expect(out).To(And(
				ContainSubstring("Warning: no CRL is published for the root certificate, so none was re-issued"),
				ContainSubstring("Agents that check revocation for the whole chain"),
				ContainSubstring("refuse connections until one is"),
				ContainSubstring("The exported key is what signs one"),
				ContainSubstring(`"Re-signing the root certificate's CRL" in docs/ca-key-security.md`),
				ContainSubstring("--delete-stored --fingerprint "+publicFingerprint(bundle()[1].PublicKey)),
				Not(ContainSubstring("was re-issued and runs until"))))
		})

		It("copies the key and warns when only another root's CRL is published", func() {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			Expect(err).NotTo(HaveOccurred())
			template := &x509.Certificate{
				SerialNumber:          big.NewInt(time.Now().UnixNano()),
				Subject:               pkix.Name{CommonName: "other root"},
				NotBefore:             time.Now().Add(-time.Hour),
				NotAfter:              time.Now().Add(time.Hour),
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				BasicConstraintsValid: true,
				IsCA:                  true,
				SubjectKeyId:          []byte{1},
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
			Expect(err).NotTo(HaveOccurred())
			other, err := x509.ParseCertificate(der)
			Expect(err).NotTo(HaveOccurred())
			der, err = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
				Number: big.NewInt(3), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(time.Hour),
			}, other, key)
			Expect(err).NotTo(HaveOccurred())
			certs := bundle()
			Expect(store.SaveCACert(ctx,
				ca.EncodeCABundle([]*x509.Certificate{certs[0], other, certs[1]}))).To(Succeed())
			published := append(ownCRLOnly(), pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})...)
			Expect(store.UpdateCRL(ctx, published)).To(Succeed())

			out := copyKey()

			Expect(publicFingerprint(copied(""))).To(Equal(publicFingerprint(certs[1].PublicKey)))
			Expect(store.GetCRL(ctx)).To(Equal(published))
			Expect(out).To(And(
				ContainSubstring("Warning: no CRL is published for the root certificate, so none was re-issued"),
				ContainSubstring("crl_chain publishes it")))
		})

		It("writes nothing when the root CRL cannot be published", func() {
			if os.Geteuid() == 0 {
				Skip("root ignores directory permissions")
			}
			// A first run creates the lock files, which the second then only opens.
			copyKey()
			Expect(os.Remove(outFile)).To(Succeed())
			number := rootCRL().Number
			Expect(os.Chmod(caDir, 0o500)).To(Succeed())
			DeferCleanup(func() { Expect(os.Chmod(caDir, 0o700)).To(Succeed()) })

			_, err := runExportRootKey("--out", outFile, "--unencrypted")

			Expect(err).To(MatchError(And(
				ContainSubstring("permission denied"),
				ContainSubstring("Nothing was written"),
				ContainSubstring("still stored"))))
			expectNotWritten()
			Expect(rootCRL().Number).To(Equal(number))
		})

		DescribeTable("leaves the root CRL to crl_chain",
			func(setting func() string) {
				writeConfig(setting())
				number := rootCRL().Number
				until := rootCRL().NextUpdate.UTC().Format(time.RFC3339)

				out := copyKey()

				expectRootKeyCopied("")
				Expect(rootCRL().Number).To(Equal(number))
				Expect(out).To(ContainSubstring("maintained through crl_chain and was left as it is; " +
					"the published one runs until " + until))
			},
			Entry("file", func() string {
				return "crl_chain:\n  file: " + filepath.Join(outDir, "chain.pem") + "\n"
			}),
			Entry("urls", func() string { return "crl_chain:\n  urls: [\"https://crl.invalid/root.crl\"]\n" }),
		)

		It("says when crl_chain is set and no root CRL is published", func() {
			writeConfig("crl_chain:\n  file: " + filepath.Join(outDir, "chain.pem") + "\n")
			blob, err := store.GetCRL(ctx)
			Expect(err).NotTo(HaveOccurred())
			chain, err := ca.DecodeCRLChain(blob)
			Expect(err).NotTo(HaveOccurred())
			Expect(store.UpdateCRL(ctx,
				pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: chain[0].Raw}))).To(Succeed())

			Expect(copyKey()).To(ContainSubstring("none is published"))
		})

		Context("when the stored key is not usable", func() {
			// swapKey replaces the stored root key with another store's.
			swapKey := func(passphrase string) []byte {
				GinkgoHelper()
				other := bootstrap(GinkgoT().TempDir(), passphrase)
				keyPEM, err := other.GetCARootKey(ctx)
				Expect(err).NotTo(HaveOccurred())
				Expect(store.SaveCARootKey(ctx, keyPEM)).To(Succeed())
				return keyPEM
			}

			It("copies a key that matches no certificate, warns and leaves the CRL alone", func() {
				keyPEM := swapKey("")
				number := rootCRL().Number

				out := copyKey()

				block, _ := pem.Decode(keyPEM)
				key, err := x509.ParseECPrivateKey(block.Bytes)
				Expect(err).NotTo(HaveOccurred())
				Expect(key.PublicKey.Equal(copied(""))).To(BeTrue())
				Expect(out).To(And(
					ContainSubstring("Warning: the stored root key is not usable"),
					ContainSubstring("matches no self-signed certificate")))
				Expect(rootCRL().Number).To(Equal(number))

				m := regexp.MustCompile(`--fingerprint ([0-9a-f]{64})`).FindStringSubmatch(out)
				Expect(m).NotTo(BeNil(), out)
				_, err = deleteKey(m[1])
				Expect(err).NotTo(HaveOccurred())
				Expect(store.HasCARootKey(ctx)).To(BeFalse())
			})

			// The fingerprint is of the public key, so a key that cannot be read
			// has none, and neither step can say what it would act on.
			DescribeTable("refuses both steps for a key it cannot read, writing and deleting nothing",
				func(replace func() (keyPEM []byte, source string), want string) {
					keyPEM, source := replace()
					number := rootCRL().Number
					expected := And(ContainSubstring("cannot read the root key stored at"), ContainSubstring(want))
					const byHand = "Remove or replace the stored key by hand: " +
						`see "A stored root key that cannot be read" in docs/operator-cli.md`
					if source != "" {
						expected = And(expected, ContainSubstring("Check its source: "+source), Not(ContainSubstring(byHand)))
					} else {
						// No passphrase opens the key, so none is asked for.
						expected = And(expected, ContainSubstring(byHand), Not(ContainSubstring("Check its source")),
							Not(ContainSubstring("ca_key_passphrase_file")), Not(ContainSubstring(ca.DefaultPassphraseEnvVar)))
					}

					_, err := runExportRootKey("--out", outFile, "--out-passphrase-file", passphraseFile("offline"))
					Expect(err).To(MatchError(And(ContainSubstring("nothing was written"), expected)))
					expectNotWritten()
					_, err = deleteKey(blobFingerprint(keyPEM))
					Expect(err).To(MatchError(And(ContainSubstring("nothing was deleted"), expected)))

					expectKeyStored(keyPEM)
					Expect(rootCRL().Number).To(Equal(number))
				},
				Entry("the wrong passphrase in the file", func() ([]byte, string) {
					mine := passphraseFile("mine")
					writeConfig("ca_key_passphrase_file: " + mine + "\n")
					return swapKey(passphraseFile("theirs")), `the file "` + mine + `", named by ca_key_passphrase_file`
				}, "decryption failed"),
				Entry("the wrong passphrase in the environment", func() ([]byte, string) {
					setEnv(ca.DefaultPassphraseEnvVar, "mine")
					return swapKey(passphraseFile("theirs")), "the environment variable " + ca.DefaultPassphraseEnvVar
				}, "decryption failed"),
				Entry("no passphrase source", func() ([]byte, string) {
					setEnv(ca.DefaultPassphraseEnvVar, "")
					return swapKey(passphraseFile("theirs")), "the environment variable " + ca.DefaultPassphraseEnvVar
				}, "set ca_key_passphrase_file"),
				Entry("not PEM", func() ([]byte, string) {
					Expect(store.SaveCARootKey(ctx, []byte("junk"))).To(Succeed())
					return []byte("junk"), ""
				}, "not PEM"),
				Entry("not a private key", func() ([]byte, string) {
					certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: bundle()[1].Raw})
					Expect(store.SaveCARootKey(ctx, certPEM)).To(Succeed())
					return certPEM, ""
				}, `unrecognized PEM type "CERTIFICATE"`),
				Entry("encrypted by another tool", func() ([]byte, string) {
					Expect(store.SaveCARootKey(ctx, opensslEncrypted())).To(Succeed())
					writeConfig("ca_key_passphrase_file: " + passphraseFile("mine") + "\n")
					return opensslEncrypted(), ""
				}, "decrypted with that tool first"),
				Entry("encrypted by another tool, with no passphrase source", func() ([]byte, string) {
					setEnv(ca.DefaultPassphraseEnvVar, "")
					Expect(store.SaveCARootKey(ctx, opensslEncrypted())).To(Succeed())
					return opensslEncrypted(), ""
				}, "not in vx-cadno's own encrypted form"),
				Entry("a truncated envelope", func() ([]byte, string) {
					Expect(store.SaveCARootKey(ctx, truncatedEnvelope())).To(Succeed())
					writeConfig("ca_key_passphrase_file: " + passphraseFile("mine") + "\n")
					return truncatedEnvelope(), ""
				}, "encrypted key envelope too short"),
				Entry("a truncated envelope, with no passphrase source", func() ([]byte, string) {
					setEnv(ca.DefaultPassphraseEnvVar, "")
					Expect(store.SaveCARootKey(ctx, truncatedEnvelope())).To(Succeed())
					return truncatedEnvelope(), ""
				}, "encrypted key envelope too short"),
				Entry("an envelope that opens and holds no key", func() ([]byte, string) {
					keyPEM := envelopeWithoutKey("mine")
					Expect(store.SaveCARootKey(ctx, keyPEM)).To(Succeed())
					writeConfig("ca_key_passphrase_file: " + passphraseFile("mine") + "\n")
					return keyPEM, ""
				}, "parsing decrypted CA key"),
			)
		})
	})

	Describe("copying encrypted", func() {
		var offline string

		encrypted := func() (string, error) {
			return runExportRootKey("--out", outFile, "--out-passphrase-file", offline)
		}

		BeforeEach(func() {
			offline = passphraseFile("offline\nnot this line\n")
		})

		It("re-encrypts an encrypted key as PKCS#8 under a passphrase of its own", func() {
			encryptedStore()
			before := storedKey()

			out, err := encrypted()

			Expect(err).NotTo(HaveOccurred(), out)
			expectRootKeyCopied("offline")
			expectKeyStored(before)
			data, err := os.ReadFile(outFile)
			Expect(err).NotTo(HaveOccurred())
			block, _ := pem.Decode(data)
			_, err = pkcs8enc.Decrypt(block.Bytes, []byte(atRest))
			Expect(err).To(HaveOccurred(), "the CA key passphrase must not open the copy")

			fingerprint := publicFingerprint(bundle()[1].PublicKey)
			Expect(out).To(And(
				ContainSubstring(`encrypted under the passphrase in "`+offline+`"`),
				ContainSubstring("openssl pkey -in "+shellQuote(outFile)+" -passin "+shellQuote("file:"+offline)),
				ContainSubstring("Fingerprint (SHA-256 of the public key): "+fingerprint),
				Not(ContainSubstring("is not encrypted")),
				Not(ContainSubstring("run this again"))))
			_, err = deleteKey(fingerprint)
			Expect(err).NotTo(HaveOccurred())
			Expect(store.HasCARootKey(ctx)).To(BeFalse())
		})

		It("refuses the passphrase the stored key is encrypted under, writing nothing", func() {
			offline = encryptedStore()
			before := storedKey()
			number := rootCRL().Number

			_, err := encrypted()

			Expect(err).To(MatchError(ContainSubstring("is the CA key passphrase")))
			expectNotWritten()
			expectKeyStored(before)
			Expect(rootCRL().Number).To(Equal(number))
		})

		It("encrypts a key stored in plaintext", func() {
			out, err := encrypted()

			Expect(err).NotTo(HaveOccurred(), out)
			expectRootKeyCopied("offline")
		})

		It("logs neither passphrase", func() {
			logFile := filepath.Join(GinkgoT().TempDir(), "ca.log")
			Expect(os.WriteFile(logFile, nil, 0o600)).To(Succeed())
			offline = passphraseFile("s3cret-offline")
			atRestFile := encryptedStore()
			writeConfig("verbosity: 2\nlogfile: " + logFile + "\nencrypt_ca_key: true\nca_key_passphrase_file: " +
				atRestFile + "\n")

			out, err := encrypted()

			Expect(err).NotTo(HaveOccurred(), out)
			neither := And(Not(ContainSubstring("s3cret-offline")), Not(ContainSubstring(atRest)))
			Expect(out).To(neither)
			Expect(os.ReadFile(logFile)).To(And(ContainSubstring(`"msg":"Copied the root key"`), neither))
		})

		It("succeeds again onto its own output, leaving it, and warns when others can read it", func() {
			_, err := encrypted()
			Expect(err).NotTo(HaveOccurred())
			written, err := os.ReadFile(outFile)
			Expect(err).NotTo(HaveOccurred())
			Expect(os.Chmod(outFile, 0o644)).To(Succeed())

			out, err := encrypted()

			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(And(
				ContainSubstring("already holds the stored root key, encrypted under"),
				ContainSubstring("has mode 0644")))
			Expect(os.ReadFile(outFile)).To(Equal(written))
		})
	})

	// The command always sets one or the other. A mistake that lost the
	// passphrase must fail, not write the key in plaintext.
	It("writes nothing for a destination with neither a passphrase nor the unencrypted flag", func() {
		myCA := ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		Expect(myCA.Init(ctx)).To(Succeed())
		number := rootCRL().Number

		err := copyRootKey(ctx, &bytes.Buffer{}, myCA, store, rootKeyDest{out: outFile}, "delete ")

		Expect(err).To(MatchError(ContainSubstring("neither a passphrase")))
		expectNotWritten()
		Expect(rootCRL().Number).To(Equal(number))
	})

	Describe("an existing --out file", func() {
		// refused expects a run over a file holding content to leave it, and the
		// CRL, as they were.
		refused := func(content []byte, want string, form ...string) {
			GinkgoHelper()
			Expect(os.WriteFile(outFile, content, 0o600)).To(Succeed())
			number := rootCRL().Number

			_, err := runExportRootKey(append([]string{"--out", outFile}, form...)...)

			Expect(err).To(MatchError(ContainSubstring(want)))
			Expect(os.ReadFile(outFile)).To(Equal(content))
			Expect(rootCRL().Number).To(Equal(number))
		}

		// encode returns keyPEM, a plaintext key as it is stored, in the form of
		// an offline copy.
		encode := func(keyPEM []byte, passphrase string) []byte {
			GinkgoHelper()
			block, _ := pem.Decode(keyPEM)
			key, err := x509.ParseECPrivateKey(block.Bytes)
			Expect(err).NotTo(HaveOccurred())
			data, err := ca.EncodeOfflineRootKey(key, []byte(passphrase), passphrase == "")
			Expect(err).NotTo(HaveOccurred())
			return data
		}

		otherKey := func() []byte {
			GinkgoHelper()
			keyPEM, err := bootstrap(GinkgoT().TempDir(), "").GetCARootKey(ctx)
			Expect(err).NotTo(HaveOccurred())
			return keyPEM
		}

		It("is refused when it is encrypted under another passphrase", func() {
			refused(encode(storedKey(), "theirs"), "does not open under the passphrase",
				"--out-passphrase-file", passphraseFile("mine"))
		})

		// No passphrase opens these here, the right one included, so the refusal
		// must not ask for another.
		DescribeTable("is refused when it is encrypted in a form this command does not write",
			func(content func(passphraseFile string) []byte) {
				offline := passphraseFile("mine")
				existing := content(offline)
				Expect(os.WriteFile(outFile, existing, 0o600)).To(Succeed())
				number := rootCRL().Number

				_, err := runExportRootKey("--out", outFile, "--out-passphrase-file", offline)

				Expect(err).To(MatchError(And(
					ContainSubstring("is encrypted in a form this command neither writes nor reads"),
					ContainSubstring("choose a new path"),
					Not(ContainSubstring("give the passphrase")))))
				Expect(os.ReadFile(outFile)).To(Equal(existing))
				Expect(rootCRL().Number).To(Equal(number))
			},
			Entry("by openssl, under the same passphrase", func(offline string) []byte {
				openssl, err := exec.LookPath("openssl")
				if err != nil {
					Skip("openssl is not on PATH")
				}
				encrypted, err := exec.Command(openssl, "pkey", "-in", store.CARootKeyPath(),
					"-aes256", "-passout", "file:"+offline).Output()
				Expect(err).NotTo(HaveOccurred())
				Expect(string(encrypted)).To(HavePrefix("-----BEGIN ENCRYPTED PRIVATE KEY-----"))
				return encrypted
			}),
			Entry("in the form vx-cadno stores", func(string) []byte {
				encryptedStore()
				return storedKey()
			}),
		)

		It("is refused when it is encrypted and --unencrypted is given", func() {
			refused(encode(storedKey(), "theirs"), "is encrypted, which is not what --unencrypted", "--unencrypted")
		})

		It("is refused when it holds the key in plaintext and a passphrase is given", func() {
			refused(encode(storedKey(), ""), `already holds the stored root key as an unencrypted "PRIVATE KEY" block`,
				"--out-passphrase-file", passphraseFile("mine"))
		})

		It("is refused when it holds the key in plaintext, but not as PKCS#8", func() {
			refused(storedKey(), `as an unencrypted "EC PRIVATE KEY" block`, "--unencrypted")
		})

		It("is refused when it holds another key", func() {
			refused(encode(otherKey(), ""), "does not hold the stored root key", "--unencrypted")
			refused(encode(otherKey(), "mine"), "does not hold the stored root key",
				"--out-passphrase-file", passphraseFile("mine"))
		})

		DescribeTable("is refused when anything surrounds the key",
			func(before, after string) {
				refused([]byte(before+string(encode(storedKey(), ""))+after), "does not hold the stored root key",
					"--unencrypted")
			},
			Entry("after it", "", "trailing"),
			Entry("before it", "a note\n", ""),
			Entry("a line that only looks like the start of a block", "-----BEGIN NOTHING\n", ""),
		)

		It("is refused when it is a symlink to a copy of the key", func() {
			copyKey()
			link := filepath.Join(outDir, "link.pem")
			Expect(os.Symlink(outFile, link)).To(Succeed())

			_, err := runExportRootKey("--out", link, "--unencrypted")

			Expect(err).To(MatchError(ContainSubstring("is not a regular file")))
		})
	})

	It("says an unencrypted copy is one, and how to protect it", func() {
		encryptedStore()
		expected := And(
			ContainSubstring(`"`+outFile+`" is not encrypted: anyone who can read it holds the root key`),
			ContainSubstring("before deleting the stored key, run this again with a new --out and --out-passphrase-file"),
			ContainSubstring(`then remove "`+outFile+`"`),
			Not(ContainSubstring("openssl")))

		Expect(copyKey()).To(expected)
		expectRootKeyCopied("")
		// And again over the file the first run wrote.
		Expect(copyKey()).To(expected)
	})

	Describe("deleting", func() {
		It("removes the key and says what it cannot remove", func() {
			fingerprint := publicFingerprint(bundle()[1].PublicKey)

			out, err := deleteKey(fingerprint)

			Expect(err).NotTo(HaveOccurred())
			Expect(store.HasCARootKey(ctx)).To(BeFalse())
			Expect(out).To(And(
				ContainSubstring("Deleted the stored root key"),
				ContainSubstring("backups"),
				ContainSubstring("etcd history"),
				ContainSubstring("SQL write-ahead logs and replicas"),
				ContainSubstring("Redis append-only files"),
				ContainSubstring("Restart every vx-cadno process"),
			))
		})

		DescribeTable("refuses a fingerprint that does not match, and keeps the key",
			func(fingerprint func(right string) string) {
				before := storedKey()
				right := publicFingerprint(bundle()[1].PublicKey)

				_, err := deleteKey(fingerprint(right))

				Expect(err).To(MatchError(And(
					ContainSubstring("does not match"), ContainSubstring("nothing was deleted"))))
				Expect(err.Error()).NotTo(ContainSubstring(right))
				expectKeyStored(before)
			},
			Entry("another digest", func(string) string { return strings.Repeat("0", 64) }),
			Entry("a prefix", func(right string) string { return right[:32] }),
			Entry("upper case", strings.ToUpper),
			Entry("nothing", func(string) string { return "" }),
			Entry("the stored bytes' digest", func(string) string { return blobFingerprint(storedKey()) }),
		)

		It("fails when no root key is stored", func() {
			Expect(store.DeleteCARootKey(ctx)).To(Succeed())
			_, err := deleteKey(strings.Repeat("0", 64))
			Expect(err).To(MatchError(ContainSubstring("no root key is stored")))
		})

		It("says the key is still stored, and where, when the delete fails", func() {
			if os.Geteuid() == 0 {
				Skip("root ignores directory permissions")
			}
			keyPath := moveKeysOutside()
			keyDir := filepath.Dir(keyPath)
			copyKey()
			fingerprint := publicFingerprint(bundle()[1].PublicKey)
			Expect(os.Chmod(keyDir, 0o500)).To(Succeed())
			DeferCleanup(func() { Expect(os.Chmod(keyDir, 0o700)).To(Succeed()) })

			_, err := deleteKey(fingerprint)
			Expect(err).To(MatchError(And(
				ContainSubstring("the root key is still stored at "+`"`+keyPath+`"`),
				ContainSubstring("permission denied"))))
			Expect(keyPath).To(BeARegularFile())
		})

		It("says the file a symlinked root key pointed to still holds it", func() {
			target := filepath.Join(outDir, "target.pem")
			Expect(os.Rename(store.CARootKeyPath(), target)).To(Succeed())
			Expect(os.Symlink(target, store.CARootKeyPath())).To(Succeed())

			out, err := deleteKey(publicFingerprint(bundle()[1].PublicKey))

			Expect(err).NotTo(HaveOccurred())
			Expect(out).To(ContainSubstring("was a symbolic link: " + `"` + target + `"` + " still holds the root key"))
		})

		It("logs under its own role", func() {
			logFile := filepath.Join(GinkgoT().TempDir(), "ca.log")
			Expect(os.WriteFile(logFile, nil, 0o600)).To(Succeed())
			writeConfig("logfile: " + logFile + "\n")

			_, err := deleteKey(publicFingerprint(bundle()[1].PublicKey))

			Expect(err).NotTo(HaveOccurred())
			Expect(os.ReadFile(logFile)).To(And(
				ContainSubstring(`"msg":"Deleted the stored root key"`),
				ContainSubstring(`"role":"export-root-key"`)))
		})
	})

	// Laid out this way, private/root_key.pem is the key generated for certname
	// "root", which neither step may touch.
	DescribeTable("finds no root key where ca_key_file is in the private key directory",
		func(args func() []string) {
			caDir = GinkgoT().TempDir()
			setEnv("VX_CADNO_CADIR", caDir)
			caKeyFile := filepath.Join(caDir, "private", "ca_key.pem")
			writeConfig("ca_key_file: " + caKeyFile + "\n")
			var err error
			store, err = storage.NewServiceFromSpec(storage.BackendSpec{LocalDir: caDir, CAKeyFile: caKeyFile})
			Expect(err).NotTo(HaveOccurred())
			Expect(testutil.SeedSingleTierCA(ctx, store, "puppet.test")).To(Succeed())
			Expect(ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test").Init(ctx)).To(Succeed())
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			Expect(err).NotTo(HaveOccurred())
			der, err := x509.MarshalPKCS8PrivateKey(key)
			Expect(err).NotTo(HaveOccurred())
			certnameKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
			path := filepath.Join(caDir, "private", "root_key.pem")
			Expect(os.WriteFile(path, certnameKey, 0o600)).To(Succeed())
			crl, err := store.GetCRL(ctx)
			Expect(err).NotTo(HaveOccurred())

			out, err := runExportRootKey(args()...)

			Expect(err).To(MatchError(And(
				ContainSubstring("no root key is stored"),
				ContainSubstring(`ca_key_file is in the private key directory`),
				ContainSubstring(`the key of certname "root"`),
				Not(ContainSubstring("blob")))))
			Expect(out).NotTo(ContainSubstring("--fingerprint "))
			expectNotWritten()
			Expect(os.ReadFile(path)).To(Equal(certnameKey))
			Expect(store.GetCRL(ctx)).To(Equal(crl))
		},
		Entry("copying", func() []string { return []string{"--out", outFile, "--unencrypted"} }),
		// The fingerprint of that file, which would match if it were read.
		Entry("deleting", func() []string {
			data, err := os.ReadFile(filepath.Join(caDir, "private", "root_key.pem"))
			Expect(err).NotTo(HaveOccurred())
			block, _ := pem.Decode(data)
			key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			Expect(err).NotTo(HaveOccurred())
			signer, ok := key.(crypto.Signer)
			Expect(ok).To(BeTrue())
			return []string{"--delete-stored", "--fingerprint", publicFingerprint(signer.Public())}
		}),
	)

	DescribeTable("refuses while another process holds the store",
		func(args func() []string) {
			lock, err := storage.New(caDir).AcquireInstanceLock(ctx)
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(func() { Expect(lock.Unlock()).To(Succeed()) })
			before := storedKey()

			_, err = runExportRootKey(args()...)
			var locked *storage.StoreLockedError
			Expect(errors.As(err, &locked)).To(BeTrue(), "got: %v", err)
			expectKeyStored(before)
			expectNotWritten()
		},
		Entry("copying", func() []string { return []string{"--out", outFile, "--unencrypted"} }),
		Entry("deleting", func() []string {
			return []string{"--delete-stored", "--fingerprint", publicFingerprint(bundle()[1].PublicKey)}
		}),
	)

	DescribeTable("does not proceed while the bootstrap lock is held",
		func(args func() []string) {
			held, release := make(chan struct{}), make(chan struct{})
			released := make(chan error, 1)
			go func() {
				released <- store.WithLock(ctx, ca.LockNameBootstrap, func() error {
					close(held)
					<-release
					return nil
				})
			}()
			Eventually(held).Should(BeClosed())
			DeferCleanup(func() {
				close(release)
				Eventually(released).Should(Receive(Succeed()))
			})
			before := storedKey()
			number := rootCRL().Number

			deadline, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			root := newRootCmd()
			var output bytes.Buffer
			root.SetOut(&output)
			root.SetErr(&output)
			root.SetArgs(append([]string{"export-root-key"}, args()...))
			err := root.ExecuteContext(deadline)

			Expect(err).To(MatchError(context.DeadlineExceeded), output.String())
			expectKeyStored(before)
			expectNotWritten()
			Expect(rootCRL().Number).To(Equal(number))
		},
		Entry("copying", func() []string { return []string{"--out", outFile, "--unencrypted"} }),
		Entry("deleting", func() []string {
			return []string{"--delete-stored", "--fingerprint", publicFingerprint(bundle()[1].PublicKey)}
		}),
	)

	It("quotes what it reads off the root certificate, so it cannot forge a line", func() {
		newKey := func() (*ecdsa.PrivateKey, []byte) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			Expect(err).NotTo(HaveOccurred())
			der, err := x509.MarshalPKCS8PrivateKey(key)
			Expect(err).NotTo(HaveOccurred())
			return key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		}
		newCert := func(cn string, pub crypto.PublicKey, parent *x509.Certificate, signer crypto.Signer) *x509.Certificate {
			template := &x509.Certificate{
				SerialNumber:          big.NewInt(time.Now().UnixNano()),
				Subject:               pkix.Name{CommonName: cn},
				NotBefore:             time.Now().Add(-time.Hour),
				NotAfter:              time.Now().Add(time.Hour),
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				BasicConstraintsValid: true,
				IsCA:                  true,
			}
			if parent == nil {
				parent = template
			}
			der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
			Expect(err).NotTo(HaveOccurred())
			cert, err := x509.ParseCertificate(der)
			Expect(err).NotTo(HaveOccurred())
			return cert
		}
		caDir = GinkgoT().TempDir()
		setEnv("VX_CADNO_CADIR", caDir)
		store = storage.New(caDir)
		rootKey, rootPEM := newKey()
		caKey, caPEM := newKey()
		root := newCert("root\nForged line", rootKey.Public(), nil, rootKey)
		caCert := newCert("Puppet CA: puppet.test", caKey.Public(), root, rootKey)
		Expect(store.EnsureDirs(ctx)).To(Succeed())
		Expect(store.SaveCAKey(ctx, caPEM)).To(Succeed())
		Expect(store.SaveCARootKey(ctx, rootPEM)).To(Succeed())
		Expect(store.SaveCACert(ctx, ca.EncodeCABundle([]*x509.Certificate{caCert, root}))).To(Succeed())

		out := copyKey()

		Expect(out).To(ContainSubstring(`Root certificate: "CN=root\nForged line"`))
		Expect(out).NotTo(ContainSubstring("\nForged line"))
	})
})
