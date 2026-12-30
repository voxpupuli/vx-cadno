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

package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/pkcs8enc"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

// twoTierProvider is a KeyProvider holding one key in memory.
type twoTierProvider struct{ key crypto.Signer }

func (p *twoTierProvider) Load(context.Context) (crypto.Signer, error) {
	if p.key == nil {
		return nil, ErrKeyProviderKeyNotFound
	}
	return p.key, nil
}

func (p *twoTierProvider) Generate(_ context.Context, cfg KeyConfig) (crypto.Signer, error) {
	key, err := generateKey(cfg)
	p.key = key
	return key, err
}

// putFailingBackend fails every write of one blob.
type putFailingBackend struct {
	*storage.FilesystemBackend
	key string
}

func (b putFailingBackend) Put(ctx context.Context, key string, data []byte, kind storage.BlobKind) error {
	if key == b.key {
		return errors.New("injected write failure")
	}
	return b.FilesystemBackend.Put(ctx, key, data, kind)
}

var _ = Describe("two-tier bootstrap", func() {
	var (
		ctx   context.Context
		dir   string
		store *storage.StorageService
	)

	ecdsaKey := KeyConfig{Algo: KeyAlgoECDSA, Size: 256}

	newCA := func() *CA {
		c := New(store, AutosignConfig{Mode: "off"}, "puppet.test")
		c.CAKeyConfig = ecdsaKey
		c.LeafKeyConfig = ecdsaKey
		return c
	}

	storedBundle := func() []*x509.Certificate {
		GinkgoHelper()
		data, err := store.GetCACert(ctx)
		Expect(err).NotTo(HaveOccurred())
		bundle, err := ParseCABundle(data)
		Expect(err).NotTo(HaveOccurred())
		return bundle
	}

	storedCRLs := func() []*x509.RevocationList {
		GinkgoHelper()
		data, err := store.GetCRL(ctx)
		Expect(err).NotTo(HaveOccurred())
		crls, err := decodeCRLChain(data)
		Expect(err).NotTo(HaveOccurred())
		return crls
	}

	expectNothingBootstrapped := func() {
		GinkgoHelper()
		Expect(store.HasCAKey(ctx)).To(BeFalse())
		Expect(store.HasCARootKey(ctx)).To(BeFalse())
		Expect(store.HasCACert(ctx)).To(BeFalse())
		_, err := store.GetCRL(ctx)
		Expect(err).To(MatchError(fs.ErrNotExist))
	}

	expectRootCRL := func(crl *x509.RevocationList, root *x509.Certificate) {
		GinkgoHelper()
		Expect(crl.CheckSignatureFrom(root)).To(Succeed())
		Expect(crl.Number.Int64()).To(Equal(int64(1)))
		Expect(crl.RevokedCertificateEntries).To(BeEmpty())
		Expect(crl.NextUpdate).To(BeTemporally("~", time.Now().Add(RootCRLValidity), time.Minute))
	}

	BeforeEach(func() {
		ctx = context.Background()
		dir = GinkgoT().TempDir()
		store = storage.New(dir)
	})

	captureLogs := func() *bytes.Buffer {
		var buf bytes.Buffer
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		DeferCleanup(slog.SetDefault, orig)
		return &buf
	}

	Context("on a first start", func() {
		var c *CA

		BeforeEach(func() {
			c = newCA()
			c.CAValidityDays = 100
			c.CAPathLength = 0
			Expect(c.Init(ctx)).To(Succeed())
		})

		It("stores the CA certificate followed by the root that signed it", func() {
			bundle := storedBundle()
			Expect(bundle).To(HaveLen(2))
			caCert, root := bundle[0], bundle[1]

			Expect(caCert.Raw).To(Equal(c.CACert.Raw))
			Expect(caCert.Subject.CommonName).To(Equal("Puppet CA: puppet.test"))
			Expect(root.Subject.CommonName).To(MatchRegexp(`^Puppet Root CA: [0-9a-f]{14}$`))
			Expect(caCert.CheckSignatureFrom(root)).To(Succeed())
			Expect(root.CheckSignatureFrom(root)).To(Succeed())
			Expect(root.RawIssuer).To(Equal(root.RawSubject))
			Expect(caCert.AuthorityKeyId).To(Equal(root.SubjectKeyId))
			Expect(caCert.PublicKey).NotTo(Equal(root.PublicKey))
			Expect(ValidateCABundleOrder(bundle)).To(Succeed())

			Expect(caCert.MaxPathLen).To(Equal(0))
			Expect(caCert.MaxPathLenZero).To(BeTrue())
			Expect(root.MaxPathLen).To(Equal(-1))
			for _, cert := range bundle {
				Expect(cert.NotAfter).To(BeTemporally("~", time.Now().Add(100*24*time.Hour), time.Minute))
			}
		})

		It("publishes the CA certificate's own CRL followed by the root's", func() {
			bundle := storedBundle()
			crls := storedCRLs()
			Expect(crls).To(HaveLen(2))
			Expect(crls[0].CheckSignatureFrom(bundle[0])).To(Succeed())
			Expect(crls[0].NextUpdate).To(BeTemporally("~", time.Now().Add(c.CRLValidityDuration()), time.Minute))
			expectRootCRL(crls[1], bundle[1])
		})

		It("stores the root key privately, matching the root certificate", func() {
			info, err := os.Stat(store.CARootKeyPath())
			Expect(err).NotTo(HaveOccurred())
			Expect(info.Mode().Perm() & 0o077).To(BeZero())

			key, root, err := c.loadRootKey(ctx)
			Expect(err).NotTo(HaveOccurred())
			Expect(root.Raw).To(Equal(storedBundle()[1].Raw))
			Expect(publicKeysEqual(key.Public(), root.PublicKey)).To(BeTrue())
		})

		It("produces a chain and CRLs that openssl accepts for a new leaf", func() {
			openssl, err := exec.LookPath("openssl")
			if err != nil {
				Skip("openssl is not on PATH, so the chain cannot be checked as an agent's OpenSSL would")
			}
			leaf, err := c.Generate(ctx, "agent.example.com", nil)
			Expect(err).NotTo(HaveOccurred())

			bundlePEM, err := store.GetCACert(ctx)
			Expect(err).NotTo(HaveOccurred())
			crlPEM, err := store.GetCRL(ctx)
			Expect(err).NotTo(HaveOccurred())
			work := GinkgoT().TempDir()
			files := map[string][]byte{
				"bundle.pem": bundlePEM,
				"crls.pem":   crlPEM,
				"own.pem":    encodeCRLChain(storedCRLs()[:1]),
				"leaf.pem":   leaf.CertificatePEM,
			}
			for name, data := range files {
				Expect(os.WriteFile(filepath.Join(work, name), data, 0o600)).To(Succeed())
			}
			verify := func(crlFile string) (string, error) {
				out, err := exec.Command(openssl, "verify", "-crl_check_all",
					"-CAfile", filepath.Join(work, "bundle.pem"),
					"-CRLfile", filepath.Join(work, crlFile),
					filepath.Join(work, "leaf.pem")).CombinedOutput()
				return string(out), err
			}

			out, err := verify("crls.pem")
			Expect(err).NotTo(HaveOccurred(), out)
			// Without the root's CRL the full-chain check has to fail, or the
			// success above would prove nothing about it.
			out, err = verify("own.pem")
			Expect(err).To(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("unable to get certificate CRL"))
		})
	})

	It("leaves nothing behind when a CRL cannot be signed", func() {
		c := newCA()
		// Overflows time.Duration, putting nextUpdate before thisUpdate.
		c.CRLValidityDays = 200000

		Expect(c.Init(ctx)).To(MatchError(ContainSubstring("CRL")))
		expectNothingBootstrapped()
	})

	// The bundle is the last write, and the only one that makes a bootstrap
	// count: a failure of any write before it, or of the bundle itself, leaves a
	// CA key with no certificate.
	DescribeTable("is refused at the next start after a write fails, until the keys are removed",
		func(failingKey, message string, keyOut bool) {
			out := filepath.Join(GinkgoT().TempDir(), "root.pem")
			rootKeyStored := !keyOut && failingKey != storage.KeyCARootKey
			c := newCA()
			c.Storage = storage.NewWithBackend(
				putFailingBackend{storage.NewFilesystemBackend(dir), failingKey}, filepath.Join(dir, "private"))
			if keyOut {
				c.RootKeyOut = out
				c.RootKeyOutUnencrypted = true
			}
			failed := c.Init(ctx)
			Expect(failed).To(MatchError(And(
				ContainSubstring(message), ContainSubstring("injected write failure"))))
			Expect(store.HasCACert(ctx)).To(BeFalse())
			Expect(store.HasCARootKey(ctx)).To(Equal(rootKeyStored))
			// Every key the next start refuses is named, and no other, and only
			// that refusal is a reason to remove them.
			keys := "the CA key"
			if rootKeyStored {
				keys = "the CA key and the root key (" + store.CARootKeyPath() + ")"
			}
			Expect(failed).To(MatchError(ContainSubstring(
				"only if that start is refused because no CA certificate is stored, remove " + keys + " (see")))
			// The file left at RootKeyOut is named, with what to do with it.
			if keyOut {
				Expect(failed).To(MatchError(And(
					ContainSubstring("The root key had already been written to "+out),
					ContainSubstring("ca_crt.pem"),
					ContainSubstring("delete that file"),
					ContainSubstring("keep it"))))
				Expect(out).To(BeARegularFile())
			} else {
				Expect(failed).NotTo(MatchError(ContainSubstring("had already been written")))
			}

			err := newCA().Init(ctx)
			Expect(err).To(MatchError(ContainSubstring("a CA key already exists")))
			// The sentence before the wrapped error joins it cleanly.
			Expect(err.Error()).NotTo(ContainSubstring(".:"))
			if keyOut {
				Expect(os.Remove(out)).To(Succeed())
			}
			if !rootKeyStored {
				Expect(err).NotTo(MatchError(ContainSubstring("root key")))
			} else {
				// Restoring the certificate is also on offer, and needs the
				// root key kept.
				Expect(err).To(MatchError(ContainSubstring(
					"if you remove the CA key to bootstrap afresh, remove it too")))
				Expect(store.DeleteCARootKey(ctx)).To(Succeed())
			}
			Expect(os.Remove(store.CAKeyPath())).To(Succeed())

			// Whatever the failed attempt left, the CRL blob included, is
			// replaced.
			retry := newCA()
			retry.RootKeyOut = c.RootKeyOut
			retry.RootKeyOutUnencrypted = c.RootKeyOutUnencrypted
			Expect(retry.Init(ctx)).To(Succeed())
			bundle := storedBundle()
			crls := storedCRLs()
			Expect(crls).To(HaveLen(2))
			Expect(crls[0].CheckSignatureFrom(bundle[0])).To(Succeed())
			expectRootCRL(crls[1], bundle[1])
			Expect(store.GetCAPubKey(ctx)).NotTo(BeEmpty())
			Expect(store.HasInventory(ctx)).To(BeTrue())
		},
		Entry("the root key", storage.KeyCARootKey, "failed to write the root key", false),
		Entry("the public key, with the root key stored", storage.KeyCAPubKey, "failed to write CA public key", false),
		Entry("the public key, with RootKeyOut set", storage.KeyCAPubKey, "failed to write CA public key", true),
		Entry("the CRL, with the root key stored", storage.KeyCRL, "failed to write initial CRL", false),
		Entry("the CRL, with RootKeyOut set", storage.KeyCRL, "failed to write initial CRL", true),
		Entry("the inventory, with the root key stored", storage.KeyInventory, "failed to create inventory", false),
		Entry("the inventory, with RootKeyOut set", storage.KeyInventory, "failed to create inventory", true),
		Entry("the bundle, with the root key stored", storage.KeyCACert, "failed to write CA cert", false),
		Entry("the bundle, with RootKeyOut set", storage.KeyCACert, "failed to write CA cert", true),
	)

	// The CA key is the first store write after the file, and leaves nothing for
	// a next start to refuse.
	It("names the RootKeyOut file when the CA key cannot be written", func() {
		out := filepath.Join(GinkgoT().TempDir(), "root.pem")
		c := newCA()
		c.Storage = storage.NewWithBackend(
			putFailingBackend{storage.NewFilesystemBackend(dir), storage.KeyCAKey}, filepath.Join(dir, "private"))
		c.RootKeyOut = out
		c.RootKeyOutUnencrypted = true

		Expect(c.Init(ctx)).To(MatchError(And(
			ContainSubstring("failed to write CA key"),
			ContainSubstring("The root key had already been written to "+out),
			ContainSubstring("delete that file"))))
		Expect(out).To(BeARegularFile())
	})

	It("carries the root CRL unchanged across a re-issue and a revocation", func() {
		c := newCA()
		Expect(c.Init(ctx)).To(Succeed())
		rootCRL := storedCRLs()[1].Raw

		Expect(c.ReissueCRL(ctx)).To(Succeed())
		_, err := c.Generate(ctx, "agent.example.com", nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(c.Revoke(ctx, "agent.example.com")).To(Equal(1))

		crls := storedCRLs()
		Expect(crls).To(HaveLen(2))
		Expect(crls[0].RevokedCertificateEntries).To(HaveLen(1))
		Expect(crls[1].Raw).To(Equal(rootCRL))
	})

	It("does not hold readiness for an upstream chain, as the root's CRL is already there", func() {
		c := newCA()
		Expect(c.Init(ctx)).To(Succeed())

		Expect(c.HoldReadinessForUpstreamChain(ctx)).To(BeFalse())
	})

	It("encrypts the stored root key when the CA key is encrypted", func() {
		passphrase := filepath.Join(GinkgoT().TempDir(), "passphrase")
		Expect(os.WriteFile(passphrase, []byte("correct horse\n"), 0o600)).To(Succeed())
		c := newCA()
		c.EncryptCAKey = true
		c.KeyPassphrase = KeyPassphraseConfig{PassphraseFile: passphrase}
		Expect(c.Init(ctx)).To(Succeed())

		data, err := store.GetCARootKey(ctx)
		Expect(err).NotTo(HaveOccurred())
		block, _ := pem.Decode(data)
		Expect(block).NotTo(BeNil())
		Expect(isEncryptedPEM(block)).To(BeTrue())

		_, root, err := c.loadRootKey(ctx)
		Expect(err).NotTo(HaveOccurred())
		Expect(root.Raw).To(Equal(storedBundle()[1].Raw))
	})

	It("creates a single self-signed certificate and no root key with a key provider", func() {
		c := newCA()
		c.KeyProvider = &twoTierProvider{}
		logs := captureLogs()
		Expect(c.Init(ctx)).To(Succeed())
		Expect(logs.String()).To(MatchRegexp(`level=INFO msg="Creating a single self-signed CA certificate.*import-ca-cert`))

		bundle := storedBundle()
		Expect(bundle).To(HaveLen(1))
		Expect(bundle[0].CheckSignatureFrom(bundle[0])).To(Succeed())
		Expect(storedCRLs()).To(HaveLen(1))
		Expect(store.HasCARootKey(ctx)).To(BeFalse())
	})

	It("names only the key at the provider when a write fails with a key provider", func() {
		c := newCA()
		c.KeyProvider = &twoTierProvider{}
		c.Storage = storage.NewWithBackend(
			putFailingBackend{storage.NewFilesystemBackend(dir), storage.KeyCRL}, filepath.Join(dir, "private"))

		Expect(c.Init(ctx)).To(MatchError(And(
			ContainSubstring("failed to write initial CRL"),
			ContainSubstring("only if that start is refused because no CA certificate is stored, "+
				"remove the CA key at the configured key provider (see"),
			Not(ContainSubstring("root key")))))
	})

	It("ignores RootKeyOut with a key provider, even beside EncryptCAKey", func() {
		out := filepath.Join(GinkgoT().TempDir(), "root.pem")
		c := newCA()
		c.KeyProvider = &twoTierProvider{}
		c.RootKeyOut = out
		c.EncryptCAKey = true

		Expect(c.Init(ctx)).To(Succeed())
		Expect(storedBundle()).To(HaveLen(1))
		Expect(out).NotTo(BeAnExistingFile())
	})

	Context("when key material is left over without a CA certificate", func() {
		var rootKeyPEM []byte

		BeforeEach(func() {
			var err error
			rootKeyPEM, err = marshalPrivateKeyPEM(rootSpecKey(ecdsaKey))
			Expect(err).NotTo(HaveOccurred())
			Expect(store.EnsureDirs(ctx)).To(Succeed())
		})

		It("refuses a stored root key, naming it, and leaves it alone", func() {
			Expect(store.SaveCARootKey(ctx, rootKeyPEM)).To(Succeed())

			Expect(newCA().Init(ctx)).To(MatchError(And(
				ContainSubstring("root key"),
				ContainSubstring(store.CARootKeyPath()),
				ContainSubstring("refusing to bootstrap"),
			)))
			Expect(store.GetCARootKey(ctx)).To(Equal(rootKeyPEM))
			Expect(store.HasCAKey(ctx)).To(BeFalse())
			Expect(store.HasCACert(ctx)).To(BeFalse())
		})

		It("names both keys after a bootstrap interrupted before the bundle", func() {
			Expect(store.SaveCAKey(ctx, rootKeyPEM)).To(Succeed())
			Expect(store.SaveCARootKey(ctx, rootKeyPEM)).To(Succeed())

			Expect(newCA().Init(ctx)).To(MatchError(And(
				ContainSubstring("a CA key already exists"),
				ContainSubstring(store.CARootKeyPath()),
			)))
			Expect(store.HasCACert(ctx)).To(BeFalse())
		})

		It("still refuses a CA key alone, without mentioning a root key", func() {
			Expect(store.SaveCAKey(ctx, rootKeyPEM)).To(Succeed())

			Expect(newCA().Init(ctx)).To(MatchError(And(
				ContainSubstring("a CA key already exists"),
				Not(ContainSubstring("root key")),
			)))
			Expect(store.HasCACert(ctx)).To(BeFalse())
			Expect(store.HasCARootKey(ctx)).To(BeFalse())
		})
	})

	Context("with RootKeyOut set", func() {
		var out string

		BeforeEach(func() {
			out = filepath.Join(GinkgoT().TempDir(), "offline-root.pem")
		})

		It("writes the root key there at 0600 and not into the store", func() {
			c := newCA()
			c.RootKeyOut = out
			c.RootKeyOutUnencrypted = true
			Expect(c.Init(ctx)).To(Succeed())

			info, err := os.Stat(out)
			Expect(err).NotTo(HaveOccurred())
			Expect(info.Mode().Perm()).To(Equal(os.FileMode(0o600)))
			Expect(store.HasCARootKey(ctx)).To(BeFalse())

			data, err := os.ReadFile(out)
			Expect(err).NotTo(HaveOccurred())
			block, _ := pem.Decode(data)
			Expect(block).NotTo(BeNil())
			Expect(block.Type).To(Equal("PRIVATE KEY"))
			key, err := parsePrivateKeyDER(block.Type, block.Bytes)
			Expect(err).NotTo(HaveOccurred())
			bundle := storedBundle()
			Expect(bundle).To(HaveLen(2))
			Expect(publicKeysEqual(key.Public(), bundle[1].PublicKey)).To(BeTrue())
			// The root CRL is still published: it is signed while the key is
			// in hand.
			crls := storedCRLs()
			Expect(crls).To(HaveLen(2))
			expectRootCRL(crls[1], bundle[1])
		})

		It("refuses an existing file before writing anything to the store", func() {
			Expect(os.WriteFile(out, []byte("keep me"), 0o600)).To(Succeed())
			c := newCA()
			c.RootKeyOut = out
			c.RootKeyOutUnencrypted = true

			Expect(c.Init(ctx)).To(MatchError(fs.ErrExist))
			Expect(os.ReadFile(out)).To(Equal([]byte("keep me")))
			expectNothingBootstrapped()
		})

		It("encrypts it as PKCS#8 under its own passphrase, beside a CA key encrypted at rest", func() {
			passphrase := filepath.Join(GinkgoT().TempDir(), "passphrase")
			Expect(os.WriteFile(passphrase, []byte("at rest"), 0o600)).To(Succeed())
			c := newCA()
			c.RootKeyOut = out
			c.RootKeyOutPassphrase = []byte("offline")
			c.EncryptCAKey = true
			c.KeyPassphrase = KeyPassphraseConfig{PassphraseFile: passphrase}

			Expect(c.Init(ctx)).To(Succeed())

			Expect(store.HasCARootKey(ctx)).To(BeFalse())
			data, err := os.ReadFile(out)
			Expect(err).NotTo(HaveOccurred())
			block, rest := pem.Decode(data)
			Expect(block).NotTo(BeNil())
			Expect(rest).To(BeEmpty())
			Expect(block.Type).To(Equal("ENCRYPTED PRIVATE KEY"))
			key, err := pkcs8enc.Decrypt(block.Bytes, []byte("offline"))
			Expect(err).NotTo(HaveOccurred())
			Expect(publicKeysEqual(key.Public(), storedBundle()[1].PublicKey)).To(BeTrue())
			_, err = pkcs8enc.Decrypt(block.Bytes, []byte("at rest"))
			Expect(err).To(HaveOccurred())

			caKeyPEM, err := store.GetCAKey(ctx)
			Expect(err).NotTo(HaveOccurred())
			caBlock, _ := pem.Decode(caKeyPEM)
			Expect(caBlock).NotTo(BeNil())
			_, err = decryptKeyDER(caBlock.Bytes, []byte("at rest"))
			Expect(err).NotTo(HaveOccurred())
		})

		DescribeTable("refuses unless told to encrypt it or not to, writing nothing",
			func(passphrase []byte, unencrypted bool, want string) {
				c := newCA()
				c.RootKeyOut = out
				c.RootKeyOutPassphrase = passphrase
				c.RootKeyOutUnencrypted = unencrypted

				Expect(c.Init(ctx)).To(MatchError(ContainSubstring(want)))
				Expect(out).NotTo(BeAnExistingFile())
				expectNothingBootstrapped()
			},
			Entry("neither", nil, false, "neither a passphrase"),
			Entry("both", []byte("offline"), true, "both a passphrase"),
			Entry("a passphrase openssl cannot read", []byte("off\x00line"), false, "NUL"),
		)

		It("fails before writing anything to the store when the file cannot be created", func() {
			c := newCA()
			c.RootKeyOut = filepath.Join(dir, "no-such-directory", "root.pem")
			c.RootKeyOutUnencrypted = true

			Expect(c.Init(ctx)).To(MatchError(fs.ErrNotExist))
			expectNothingBootstrapped()
		})

		// A directory that may be written but not read takes the file and then
		// cannot be opened to flush it.
		It("leaves no file behind when its directory cannot be flushed", func() {
			if os.Geteuid() == 0 {
				Skip("root ignores directory permissions")
			}
			outDir := filepath.Dir(out)
			Expect(os.Chmod(outDir, 0o300)).To(Succeed())
			DeferCleanup(func() { Expect(os.Chmod(outDir, 0o700)).To(Succeed()) })
			c := newCA()
			c.RootKeyOut = out
			c.RootKeyOutUnencrypted = true

			Expect(c.Init(ctx)).To(MatchError(And(
				ContainSubstring("failed to write the root key"), ContainSubstring("to flush it"))))
			Expect(out).NotTo(BeAnExistingFile())
			expectNothingBootstrapped()
		})
	})

	// private/ holds the generated key of each certname, so root_key.pem there
	// is the key of certname "root" and no root key is written over it.
	Context("with ca_key_file in the private key directory", func() {
		var cadir string

		// layout replaces store with one configured that way.
		layout := func(localDir string) {
			GinkgoHelper()
			var err error
			store, err = storage.NewServiceFromSpec(storage.BackendSpec{
				LocalDir:  localDir,
				CAKeyFile: filepath.Join(cadir, "private", "ca_key.pem"),
			})
			Expect(err).NotTo(HaveOccurred())
		}

		BeforeEach(func() {
			cadir = dir
		})

		DescribeTable("refuses a first start before writing any key, certificate or CRL",
			func(localDir func() string) {
				layout(localDir())

				Expect(newCA().Init(ctx)).To(MatchError(ContainSubstring(`certname "root"`)))

				expectNothingBootstrapped()
				for _, path := range []string{"ca_pub.pem", "serial", "private/ca_key.pem", "private/root_key.pem"} {
					Expect(filepath.Join(cadir, path)).NotTo(BeAnExistingFile())
				}
			},
			Entry("as configured", func() string { return cadir }),
			Entry("with cadir a symlink", func() string {
				link := filepath.Join(GinkgoT().TempDir(), "link")
				Expect(os.Symlink(cadir, link)).To(Succeed())
				return link
			}),
		)

		It("bootstraps with RootKeyOut, which keeps the root key out of there", func() {
			layout(cadir)
			c := newCA()
			c.RootKeyOut = filepath.Join(GinkgoT().TempDir(), "root.pem")
			c.RootKeyOutUnencrypted = true

			Expect(c.Init(ctx)).To(Succeed())
			Expect(storedBundle()).To(HaveLen(2))
		})

		It("bootstraps with a key provider, which has no root key to keep", func() {
			layout(cadir)
			c := newCA()
			c.KeyProvider = &twoTierProvider{}

			Expect(c.Init(ctx)).To(Succeed())
			Expect(storedBundle()).To(HaveLen(1))
		})

		It("starts an existing deployment as before", func() {
			layout(cadir)
			Expect(testutil.SeedSingleTierCA(ctx, store, "puppet.test")).To(Succeed())

			Expect(newCA().Init(ctx)).To(Succeed())
			Expect(storedBundle()).To(HaveLen(1))
		})

		It("logs nothing about a root key when certname \"root\" has a key there", func() {
			layout(cadir)
			Expect(testutil.SeedSingleTierCA(ctx, store, "puppet.test")).To(Succeed())
			other, err := marshalPrivateKeyPEM(rootSpecKey(ecdsaKey))
			Expect(err).NotTo(HaveOccurred())
			certnameKey := filepath.Join(cadir, "private", "root_key.pem")
			Expect(os.WriteFile(certnameKey, other, 0o600)).To(Succeed())
			logs := captureLogs()
			c := newCA()
			// The key is plaintext, which for a root key would be warned about.
			c.EncryptCAKey = true

			Expect(c.Init(ctx)).To(Succeed())

			Expect(logs.String()).NotTo(MatchRegexp(`(?i)root.key`))
			Expect(os.ReadFile(certnameKey)).To(Equal(other))
		})

		It("bootstraps cleanly once ca_key_file has a directory of its own", func() {
			layout(cadir)
			Expect(newCA().Init(ctx)).To(MatchError(ContainSubstring(`certname "root"`)))

			var err error
			store, err = storage.NewServiceFromSpec(storage.BackendSpec{
				LocalDir:  cadir,
				CAKeyFile: filepath.Join(cadir, "keys", "ca_key.pem"),
			})
			Expect(err).NotTo(HaveOccurred())
			Expect(newCA().Init(ctx)).To(Succeed())

			Expect(storedBundle()).To(HaveLen(2))
			Expect(storedCRLs()).To(HaveLen(2))
			Expect(filepath.Join(cadir, "keys", "root_key.pem")).To(BeARegularFile())
		})
	})

	Context("seeding a missing CRL blob", func() {
		BeforeEach(func() {
			Expect(newCA().Init(ctx)).To(Succeed())
			Expect(os.Remove(store.CRLPath())).To(Succeed())
		})

		It("writes both CRLs when the root key is stored", func() {
			Expect(newCA().Init(ctx)).To(Succeed())

			bundle := storedBundle()
			crls := storedCRLs()
			Expect(crls).To(HaveLen(2))
			Expect(crls[0].CheckSignatureFrom(bundle[0])).To(Succeed())
			expectRootCRL(crls[1], bundle[1])
		})

		It("writes only the CA certificate's own CRL without a root key", func() {
			Expect(store.DeleteCARootKey(ctx)).To(Succeed())
			Expect(newCA().Init(ctx)).To(Succeed())

			crls := storedCRLs()
			Expect(crls).To(HaveLen(1))
			Expect(crls[0].CheckSignatureFrom(storedBundle()[0])).To(Succeed())
		})

		It("writes only the CA certificate's own CRL when the root key is not usable", func() {
			other, err := marshalPrivateKeyPEM(rootSpecKey(ecdsaKey))
			Expect(err).NotTo(HaveOccurred())
			Expect(store.SaveCARootKey(ctx, other)).To(Succeed())
			Expect(newCA().Init(ctx)).To(Succeed())

			Expect(storedCRLs()).To(HaveLen(1))
		})

		It("fails, writing no CRL, when the root key cannot be read", func() {
			Expect(os.Remove(store.CARootKeyPath())).To(Succeed())
			Expect(os.Symlink(filepath.Join(dir, "gone"), store.CARootKeyPath())).To(Succeed())

			Expect(newCA().Init(ctx)).To(MatchError(storage.ErrRootKeyLinkBroken))
			_, err := store.GetCRL(ctx)
			Expect(err).To(MatchError(fs.ErrNotExist))
		})
	})

	Describe("the warning that the root certificate's CRL is not published", func() {
		const warning = "The root certificate's CRL is not published"

		// reseed removes the CRL blob and returns what the next start logs.
		reseed := func() string {
			GinkgoHelper()
			Expect(os.Remove(store.CRLPath())).To(Succeed())
			logs := captureLogs()
			Expect(newCA().Init(ctx)).To(Succeed())
			return logs.String()
		}

		It("is logged once when seeding has no root key for the stored root", func() {
			c := newCA()
			c.RootKeyOut = filepath.Join(GinkgoT().TempDir(), "root.pem")
			c.RootKeyOutUnencrypted = true
			Expect(c.Init(ctx)).To(Succeed())

			logged := reseed()
			Expect(strings.Count(logged, warning)).To(Equal(1))
			Expect(logged).To(And(
				ContainSubstring("level=WARN"),
				ContainSubstring("refuse connections"),
				ContainSubstring("crl_chain"),
				ContainSubstring("vx-cadno-ctl import --crl-chain"),
			))
		})

		// Only the first certificate is parsed to load the CA, so this must not
		// stop the start.
		It("gives way to a warning, and seeds, when a later certificate does not parse", func() {
			c := newCA()
			c.RootKeyOut = filepath.Join(GinkgoT().TempDir(), "root.pem")
			c.RootKeyOutUnencrypted = true
			Expect(c.Init(ctx)).To(Succeed())
			bundle, err := store.GetCACert(ctx)
			Expect(err).NotTo(HaveOccurred())
			broken := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER")})
			Expect(store.SaveCACert(ctx, append(bundle, broken...))).To(Succeed())

			logged := reseed()

			Expect(logged).To(MatchRegexp(
				`level=WARN msg="Could not read the certificate bundle to tell whether`))
			Expect(logged).NotTo(ContainSubstring(warning))
			Expect(storedCRLs()).To(HaveLen(1))
		})

		It("is not logged when the root key is usable", func() {
			Expect(newCA().Init(ctx)).To(Succeed())

			Expect(reseed()).NotTo(ContainSubstring(warning))
		})

		It("is not logged when there is no root above the CA certificate", func() {
			Expect(testutil.SeedSingleTierCA(ctx, store, "puppet.test")).To(Succeed())
			Expect(newCA().Init(ctx)).To(Succeed())

			Expect(reseed()).NotTo(ContainSubstring(warning))
		})
	})

	It("seeds the root CRL for a root certificate with no key usage extension", func() {
		rootKey, caKey := rootSpecKey(ecdsaKey), rootSpecKey(ecdsaKey)
		root := rootSpecCert("root", rootKey.Public(), nil, rootKey,
			func(t *x509.Certificate) { t.KeyUsage = 0 })
		caCert := rootSpecCert("Puppet CA: puppet.test", caKey.Public(), root, rootKey)
		Expect(root.KeyUsage).To(BeZero())

		caPEM, err := marshalPrivateKeyPEM(caKey)
		Expect(err).NotTo(HaveOccurred())
		rootPEM, err := marshalPrivateKeyPEM(rootKey)
		Expect(err).NotTo(HaveOccurred())
		Expect(store.EnsureDirs(ctx)).To(Succeed())
		Expect(store.SaveCAKey(ctx, caPEM)).To(Succeed())
		Expect(store.SaveCARootKey(ctx, rootPEM)).To(Succeed())
		Expect(store.SaveCACert(ctx, EncodeCABundle([]*x509.Certificate{caCert, root}))).To(Succeed())

		Expect(newCA().Init(ctx)).To(Succeed())

		crls := storedCRLs()
		Expect(crls).To(HaveLen(2))
		expectRootCRL(crls[1], root)
	})

	Describe("loading the root key", func() {
		var c *CA

		BeforeEach(func() {
			c = newCA()
			Expect(c.Init(ctx)).To(Succeed())
		})

		expectUnusable := func(reason string) {
			GinkgoHelper()
			key, root, err := c.loadRootKey(ctx)
			Expect(err).To(MatchError(ErrNoUsableRootKey))
			Expect(err).To(MatchError(ContainSubstring(reason)))
			Expect(key).To(BeNil())
			Expect(root).To(BeNil())
		}

		It("reports that none is stored", func() {
			Expect(store.DeleteCARootKey(ctx)).To(Succeed())
			expectUnusable("no root key is stored")
		})

		It("reports a blob that is not PEM", func() {
			Expect(store.SaveCARootKey(ctx, []byte("not a key"))).To(Succeed())
			expectUnusable("not PEM")
		})

		It("reports a PEM block that is not a key", func() {
			Expect(store.SaveCARootKey(ctx,
				pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("junk")}))).To(Succeed())
			expectUnusable("parse")
		})

		It("reports a key that matches no certificate in the bundle", func() {
			other, err := marshalPrivateKeyPEM(rootSpecKey(ecdsaKey))
			Expect(err).NotTo(HaveOccurred())
			Expect(store.SaveCARootKey(ctx, other)).To(Succeed())
			expectUnusable("matches no self-signed certificate")
		})

		It("reports an encrypted key whose passphrase is wrong", func() {
			encrypted, err := encryptAndMarshalKey(rootSpecKey(ecdsaKey), []byte("one passphrase"))
			Expect(err).NotTo(HaveOccurred())
			Expect(store.SaveCARootKey(ctx, encrypted)).To(Succeed())
			passphrase := filepath.Join(GinkgoT().TempDir(), "passphrase")
			Expect(os.WriteFile(passphrase, []byte("another"), 0o600)).To(Succeed())
			c.KeyPassphrase = KeyPassphraseConfig{PassphraseFile: passphrase}
			expectUnusable("decrypting")
		})

		Describe("identifying stored root key bytes", func() {
			stored := func() []byte {
				GinkgoHelper()
				keyPEM, err := store.GetCARootKey(ctx)
				Expect(err).NotTo(HaveOccurred())
				return keyPEM
			}
			fingerprintOf := func(pub crypto.PublicKey) string {
				GinkgoHelper()
				der, err := x509.MarshalPKIXPublicKey(pub)
				Expect(err).NotTo(HaveOccurred())
				sum := sha256.Sum256(der)
				return hex.EncodeToString(sum[:])
			}

			It("returns the public key's SHA-256 and the root certificate it belongs to", func() {
				fingerprint, root, err := c.IdentifyRootKey(ctx, stored())
				Expect(err).NotTo(HaveOccurred())
				Expect(root.Equal(storedBundle()[1])).To(BeTrue())
				Expect(fingerprint).To(Equal(fingerprintOf(root.PublicKey)))
			})

			It("returns the fingerprint of a key that matches no certificate, saying so", func() {
				key := rootSpecKey(ecdsaKey)
				other, err := marshalPrivateKeyPEM(key)
				Expect(err).NotTo(HaveOccurred())

				fingerprint, root, err := c.IdentifyRootKey(ctx, other)
				Expect(err).To(MatchError(ErrNoUsableRootKey))
				Expect(root).To(BeNil())
				Expect(fingerprint).To(Equal(fingerprintOf(key.Public())))
			})

			It("returns no fingerprint for bytes it cannot parse", func() {
				fingerprint, root, err := c.IdentifyRootKey(ctx, []byte("not a key"))
				Expect(err).To(MatchError(ErrNoUsableRootKey))
				Expect(root).To(BeNil())
				Expect(fingerprint).To(BeEmpty())
			})

			It("calls the key unusable where no certificate bundle is stored", func() {
				keyPEM := stored()
				Expect(os.Remove(store.CACertPath())).To(Succeed())

				fingerprint, root, err := c.IdentifyRootKey(ctx, keyPEM)
				Expect(err).To(MatchError(ErrNoUsableRootKey))
				Expect(root).To(BeNil())
				Expect(fingerprint).NotTo(BeEmpty())
			})
		})

		Describe("parsing root key bytes", func() {
			passphraseIn := func(passphrase string) {
				GinkgoHelper()
				path := filepath.Join(GinkgoT().TempDir(), "passphrase")
				Expect(os.WriteFile(path, []byte(passphrase), 0o600)).To(Succeed())
				c.KeyPassphrase = KeyPassphraseConfig{PassphraseFile: path}
			}

			It("returns a plaintext key, saying it was not encrypted", func() {
				keyPEM, err := store.GetCARootKey(ctx)
				Expect(err).NotTo(HaveOccurred())

				key, encrypted, err := c.ParseRootKey(keyPEM)

				Expect(err).NotTo(HaveOccurred())
				Expect(encrypted).To(BeFalse())
				Expect(publicKeysEqual(key.Public(), storedBundle()[1].PublicKey)).To(BeTrue())
			})

			It("decrypts a key in vx-cadno's own form", func() {
				want := rootSpecKey(ecdsaKey)
				keyPEM, err := encryptAndMarshalKey(want, []byte("one passphrase"))
				Expect(err).NotTo(HaveOccurred())
				passphraseIn("one passphrase")

				key, encrypted, err := c.ParseRootKey(keyPEM)

				Expect(err).NotTo(HaveOccurred())
				Expect(encrypted).To(BeTrue())
				Expect(publicKeysEqual(key.Public(), want.Public())).To(BeTrue())
			})

			It("returns no key under the wrong passphrase", func() {
				keyPEM, err := encryptAndMarshalKey(rootSpecKey(ecdsaKey), []byte("one passphrase"))
				Expect(err).NotTo(HaveOccurred())
				passphraseIn("another")

				key, encrypted, err := c.ParseRootKey(keyPEM)

				Expect(err).To(MatchError(ContainSubstring("decryption failed")))
				Expect(encrypted).To(BeTrue(), "the form is known without the passphrase")
				Expect(key).To(BeNil())
			})

			It("asks for a passphrase for a key in vx-cadno's own form when no source is configured", func() {
				keyPEM, err := encryptAndMarshalKey(rootSpecKey(ecdsaKey), []byte("one passphrase"))
				Expect(err).NotTo(HaveOccurred())
				GinkgoT().Setenv(DefaultPassphraseEnvVar, "")
				c.KeyPassphrase = KeyPassphraseConfig{}

				key, encrypted, err := c.ParseRootKey(keyPEM)

				Expect(err).To(MatchError(ContainSubstring("no passphrase source is configured")))
				Expect(encrypted).To(BeTrue(), "the form is known without the passphrase")
				Expect(key).To(BeNil())
			})

			DescribeTable("does not claim another tool's encrypted key as vx-cadno's own form",
				func(configure func()) {
					// An encrypted PKCS#8 key starts with a DER SEQUENCE, not the
					// envelope's version byte.
					keyPEM := pem.EncodeToMemory(&pem.Block{
						Type: "ENCRYPTED PRIVATE KEY", Bytes: append([]byte{0x30}, make([]byte, 128)...),
					})
					configure()

					key, encrypted, err := c.ParseRootKey(keyPEM)

					Expect(err).To(MatchError(errNotOwnEnvelope))
					Expect(err).NotTo(MatchError(ContainSubstring("passphrase")))
					Expect(encrypted).To(BeFalse())
					Expect(key).To(BeNil())
				},
				Entry("with a passphrase source", func() { passphraseIn("any") }),
				Entry("with no passphrase source", func() {
					GinkgoT().Setenv(DefaultPassphraseEnvVar, "")
					c.KeyPassphrase = KeyPassphraseConfig{}
				}),
			)

			It("returns no key for bytes that are not PEM", func() {
				key, _, err := c.ParseRootKey([]byte("not a key"))

				Expect(err).To(MatchError(ContainSubstring("not PEM")))
				Expect(key).To(BeNil())
			})
		})

		It("does not call a key that cannot be read unusable", func() {
			Expect(os.Remove(store.CARootKeyPath())).To(Succeed())
			Expect(os.Symlink(filepath.Join(dir, "gone"), store.CARootKeyPath())).To(Succeed())

			_, _, err := c.loadRootKey(ctx)
			Expect(err).To(MatchError(storage.ErrRootKeyLinkBroken))
			Expect(err).NotTo(MatchError(ErrNoUsableRootKey))
		})
	})
})
