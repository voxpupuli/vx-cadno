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
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/storage"
)

// getFailingBackend fails every read of one blob, with err if set, and with
// failExists the checks for its presence too. before, if set, runs ahead of
// each read and each check.
type getFailingBackend struct {
	*storage.FilesystemBackend
	key        string
	err        error
	before     func()
	failExists bool
}

func (b getFailingBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if key == b.key {
		if b.before != nil {
			b.before()
		}
		return nil, b.failure()
	}
	return b.FilesystemBackend.Get(ctx, key)
}

func (b getFailingBackend) Exists(ctx context.Context, key string) (bool, error) {
	if key == b.key {
		if b.before != nil {
			b.before()
		}
		if b.failExists {
			return false, b.failure()
		}
	}
	return b.FilesystemBackend.Exists(ctx, key)
}

func (b getFailingBackend) failure() error {
	if b.err != nil {
		return b.err
	}
	return errors.New("injected read failure")
}

// readHookBackend calls onGet ahead of each read, which fails with its error if
// there is one.
type readHookBackend struct {
	*storage.FilesystemBackend
	onGet func(key string) error
}

func (b readHookBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if err := b.onGet(key); err != nil {
		return nil, err
	}
	return b.FilesystemBackend.Get(ctx, key)
}

var _ = Describe("root CRL", func() {
	var (
		ctx     context.Context
		dir     string
		store   *storage.StorageService
		c       *CA
		logs    *bytes.Buffer
		rootKey crypto.Signer
		root    *x509.Certificate
	)

	ecdsaKey := KeyConfig{Algo: KeyAlgoECDSA, Size: 256}

	newCA := func() *CA {
		ca := New(store, AutosignConfig{Mode: "off"}, "puppet.test")
		ca.CAKeyConfig = ecdsaKey
		ca.LeafKeyConfig = ecdsaKey
		return ca
	}

	logged := func(substring string) int {
		return strings.Count(logs.String(), substring)
	}

	storedBlob := func() []byte {
		GinkgoHelper()
		data, err := store.GetCRL(ctx)
		Expect(err).NotTo(HaveOccurred())
		return data
	}

	storedCRLs := func() []*x509.RevocationList {
		GinkgoHelper()
		crls, err := decodeCRLChain(storedBlob())
		Expect(err).NotTo(HaveOccurred())
		return crls
	}

	signRootCRL := func(key crypto.Signer, issuer *x509.Certificate, number int64, nextUpdate time.Time,
		entries ...x509.RevocationListEntry,
	) *x509.RevocationList {
		GinkgoHelper()
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number:                    big.NewInt(number),
			ThisUpdate:                nextUpdate.Add(-RootCRLValidity),
			NextUpdate:                nextUpdate,
			RevokedCertificateEntries: entries,
		}, issuer, key)
		Expect(err).NotTo(HaveOccurred())
		crl, err := x509.ParseRevocationList(der)
		Expect(err).NotTo(HaveOccurred())
		return crl
	}

	// publishRootCRL replaces the stored root CRL with one numbered 7 that runs
	// out in remaining.
	publishRootCRL := func(remaining time.Duration) {
		GinkgoHelper()
		crl := signRootCRL(rootKey, root, 7, time.Now().Add(remaining), x509.RevocationListEntry{
			SerialNumber:   big.NewInt(4242),
			RevocationTime: time.Now().Add(-time.Hour),
		})
		Expect(store.UpdateCRL(ctx, encodeCRLChain([]*x509.RevocationList{storedCRLs()[0], crl}))).To(Succeed())
	}

	// junkAfterOwn is a chain that starts with the CA certificate's CRL,
	// so it reads as the stored CRL, and decodes no further.
	junkAfterOwn := func() []byte {
		GinkgoHelper()
		return append(encodeCRLChain(storedCRLs()[:1]),
			pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: []byte("junk")})...)
	}

	// publishBoth gives the bundle a root there is no key for, listed first, and
	// publishes its CRL, due, ahead of the other root's, which runs out in
	// remaining. It returns the CRL there is no key for.
	publishBoth := func(remaining time.Duration) *x509.RevocationList {
		GinkgoHelper()
		publishRootCRL(remaining)
		key := rootSpecKey(ecdsaKey)
		other := rootSpecCert("other root", key.Public(), nil, key)
		otherCRL := signRootCRL(key, other, 3, time.Now().Add(time.Hour))
		Expect(store.SaveCACert(ctx, EncodeCABundle([]*x509.Certificate{c.CACert, other, root}))).To(Succeed())
		crls := storedCRLs()
		Expect(store.UpdateCRL(ctx,
			encodeCRLChain([]*x509.RevocationList{crls[0], otherCRL, crls[1]}))).To(Succeed())
		// The roots are read at start, as after installing a bundle.
		c.RootCRLReissuer = nil
		Expect(c.setUpRootCRLReissue(ctx)).To(Succeed())
		return otherCRL
	}

	BeforeEach(func() {
		ctx = context.Background()
		dir = GinkgoT().TempDir()
		store = storage.New(dir)

		logs = &bytes.Buffer{}
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
		DeferCleanup(slog.SetDefault, orig)

		c = newCA()
		Expect(c.Init(ctx)).To(Succeed())
		var err error
		rootKey, root, err = c.loadRootKey(ctx)
		Expect(err).NotTo(HaveOccurred())
	})

	Describe("at startup", func() {
		const stored = "The root key is stored"
		const unused = "The stored root key is not used"

		restart := func(edit ...func(*CA)) *CA {
			GinkgoHelper()
			logs.Reset()
			next := newCA()
			for _, fn := range edit {
				fn(next)
			}
			Expect(next.Init(ctx)).To(Succeed())
			return next
		}

		expectStoredWarning := func() {
			GinkgoHelper()
			Expect(logged(stored)).To(Equal(1))
			Expect(logs.String()).To(MatchRegexp(`level=WARN msg="The root key is stored.*export-root-key.*vx-cadno-root-key\.pem`))
		}

		It("warns once after a bootstrap, naming the key and how to take it offline", func() {
			expectStoredWarning()
			Expect(c.RootCRLReissuer).NotTo(BeNil())
		})

		It("warns once on each later start, and can re-issue", func() {
			next := restart()
			expectStoredWarning()
			Expect(next.RootCRLReissuer).NotTo(BeNil())
		})

		It("keeps a reissuer the caller set", func() {
			sentinel := errors.New("the caller's own")
			next := restart(func(ca *CA) {
				ca.RootCRLReissuer = func(context.Context, []byte) ([]byte, error) { return nil, sentinel }
			})
			_, err := next.RootCRLReissuer(ctx, nil)
			Expect(err).To(MatchError(sentinel))
		})

		It("warns of nothing and sets no reissuer when no root key is stored", func() {
			Expect(store.DeleteCARootKey(ctx)).To(Succeed())
			next := restart()
			Expect(next.RootCRLReissuer).To(BeNil())
			Expect(logged("level=WARN")).To(BeZero())
			Expect(logged(stored)).To(BeZero())
			Expect(logged(unused)).To(BeZero())
		})

		expectUnused := func(next *CA, reason string) {
			GinkgoHelper()
			Expect(next.RootCRLReissuer).To(BeNil())
			Expect(logged(unused)).To(Equal(1))
			Expect(logs.String()).To(MatchRegexp(`level=WARN msg="` + unused + `.*` + reason))
			Expect(logged(stored)).To(BeZero())
		}

		It("warns once with the reason for a key that matches no certificate", func() {
			other, err := marshalPrivateKeyPEM(rootSpecKey(ecdsaKey))
			Expect(err).NotTo(HaveOccurred())
			Expect(store.SaveCARootKey(ctx, other)).To(Succeed())
			expectUnused(restart(), "matches no self-signed certificate")
		})

		It("treats a wrong passphrase as an unusable key, not a failed start", func() {
			encrypted, err := encryptAndMarshalKey(rootKey, []byte("one passphrase"))
			Expect(err).NotTo(HaveOccurred())
			Expect(store.SaveCARootKey(ctx, encrypted)).To(Succeed())
			passphrase := filepath.Join(GinkgoT().TempDir(), "passphrase")
			Expect(os.WriteFile(passphrase, []byte("another"), 0o600)).To(Succeed())
			expectUnused(restart(func(ca *CA) {
				ca.KeyPassphrase = KeyPassphraseConfig{PassphraseFile: passphrase}
			}), "decrypting")
		})

		It("treats a missing passphrase file as an unusable key, not an absent one", func() {
			encrypted, err := encryptAndMarshalKey(rootKey, []byte("one passphrase"))
			Expect(err).NotTo(HaveOccurred())
			Expect(store.SaveCARootKey(ctx, encrypted)).To(Succeed())
			expectUnused(restart(func(ca *CA) {
				ca.KeyPassphrase = KeyPassphraseConfig{PassphraseFile: filepath.Join(dir, "no-such-file")}
			}), "passphrase")
		})

		// failingReads is a CA whose reads of the root key fail.
		failingReads := func(err error, before func()) *CA {
			next := newCA()
			next.Storage = storage.NewWithBackend(getFailingBackend{
				FilesystemBackend: storage.NewFilesystemBackend(dir),
				key:               storage.KeyCARootKey, err: err, before: before,
			}, dir)
			return next
		}

		DescribeTable("starts without a root key it cannot read, warning once with the reason",
			func(prepare func() *CA, reason string) {
				next := prepare()
				logs.Reset()
				Expect(next.Init(ctx)).To(Succeed())
				expectUnused(next, reason)
			},
			Entry("permission denied", func() *CA {
				return failingReads(&fs.PathError{Op: "open", Path: "vx-cadno-root-key.pem", Err: fs.ErrPermission}, nil)
			}, "permission denied"),
			Entry("a dangling symlink", func() *CA {
				Expect(os.Remove(store.CARootKeyPath())).To(Succeed())
				Expect(os.Symlink(filepath.Join(dir, "gone"), store.CARootKeyPath())).To(Succeed())
				return newCA()
			}, "link"),
			Entry("any other store error", func() *CA {
				return failingReads(nil, nil)
			}, "injected read failure"),
			Entry("a failed check for one", func() *CA {
				next := newCA()
				next.Storage = storage.NewWithBackend(getFailingBackend{
					FilesystemBackend: storage.NewFilesystemBackend(dir),
					key:               storage.KeyCARootKey, failExists: true,
				}, dir)
				return next
			}, "checking for a stored root key: injected read failure"),
		)

		// The key was read and matched to its certificate by then, so it is as
		// exposed as one that is used, and both warnings are due.
		It("warns that the root key is stored and is not used when the CA bundle cannot be read again", func() {
			rootKeyRead, bundleReads := false, 0
			next := restart(func(ca *CA) {
				ca.Storage = storage.NewWithBackend(readHookBackend{
					FilesystemBackend: storage.NewFilesystemBackend(dir),
					onGet: func(key string) error {
						switch {
						case key == storage.KeyCARootKey:
							rootKeyRead = true
						case key == storage.KeyCACert && rootKeyRead:
							// The first matches the key to its certificate.
							if bundleReads++; bundleReads > 1 {
								return errors.New("injected read failure")
							}
						}
						return nil
					},
				}, dir)
			})

			Expect(next.RootCRLReissuer).To(BeNil())
			expectStoredWarning()
			Expect(logged(unused)).To(Equal(1))
			Expect(logs.String()).To(MatchRegexp(
				`level=WARN msg="` + unused + `.*reading the CA bundle to tell which.*injected read failure`))
		})

		It("fails when its context ends while the root key is read", func() {
			cancelled, cancel := context.WithCancel(ctx)
			defer cancel()
			next := failingReads(context.Canceled, cancel)
			Expect(next.Init(cancelled)).To(MatchError(context.Canceled))
			Expect(next.RootCRLReissuer).To(BeNil())
			Expect(logged(unused)).To(BeZero())
		})

		It("neither reads nor looks for the root key behind an external signer", func() {
			logs.Reset()
			reads := 0
			frontend := failingReads(nil, func() { reads++ })
			frontend.ExternalSigner = c.CAKey
			Expect(frontend.Init(ctx)).To(Succeed())
			Expect(reads).To(BeZero())
			Expect(frontend.RootCRLReissuer).To(BeNil())
			Expect(logged("root key")).To(BeZero())
		})

		Context("with NoRootCRLMaintenance set", func() {
			var reads int

			optedOut := func() *CA {
				return restart(func(ca *CA) {
					ca.NoRootCRLMaintenance = true
					ca.Storage = storage.NewWithBackend(getFailingBackend{
						FilesystemBackend: storage.NewFilesystemBackend(dir), key: storage.KeyCARootKey,
						before: func() { reads++ },
					}, filepath.Join(dir, "private"))
				})
			}

			BeforeEach(func() { reads = 0 })

			It("neither reads nor looks for the root key, nor says anything of it", func() {
				next := optedOut()

				Expect(reads).To(BeZero())
				Expect(next.RootCRLReissuer).To(BeNil())
				Expect(logs.String()).NotTo(MatchRegexp("(?i)root (key|certificate)"))
			})

			// The CRL blob is written once, so it has to be written whole.
			It("still reads the root key to seed a missing CRL", func() {
				Expect(os.Remove(store.CRLPath())).To(Succeed())

				restart(func(ca *CA) { ca.NoRootCRLMaintenance = true })

				crls := storedCRLs()
				Expect(crls).To(HaveLen(2))
				Expect(crls[1].CheckSignatureFrom(root)).To(Succeed())
				Expect(logged(stored)).To(BeZero())
			})
		})

		// What the reissuer says of a CRL it will not sign decides whether the
		// signer records a refusal.
		Describe("the reissuer and a CRL that is not its root's", func() {
			var other *x509.Certificate
			var otherKey crypto.Signer

			BeforeEach(func() {
				otherKey = rootSpecKey(ecdsaKey)
				other = rootSpecCert("other root", otherKey.Public(), nil, otherKey)
				Expect(store.SaveCACert(ctx, EncodeCABundle([]*x509.Certificate{c.CACert, other, root}))).To(Succeed())
			})

			It("passes over the CRL of another root in the bundle", func() {
				next := restart()

				_, err := next.RootCRLReissuer(ctx, signRootCRL(otherKey, other, 3, time.Now().Add(time.Hour)).Raw)

				Expect(err).To(MatchError(ErrNoUsableRootKey))
			})

			// The bundle is read at start, so the remedy is part of the message.
			const unsignedByRoot = "signed by no root certificate in the bundle; " +
				"if the CA bundle was replaced since this process started, restart vx-cadno"

			DescribeTable("rejects one that no root in the bundle signed",
				func(crl func() []byte, why string) {
					next := restart()

					der, err := next.RootCRLReissuer(ctx, crl())

					Expect(der).To(BeNil())
					Expect(err).To(MatchError(ContainSubstring(why)))
					Expect(err).NotTo(MatchError(ErrNoUsableRootKey))
				},
				Entry("under the root's name, signed by another key", func() []byte {
					forged := rootSpecCert(root.Subject.CommonName, otherKey.Public(), nil, otherKey,
						func(t *x509.Certificate) { t.Subject = root.Subject })
					return signRootCRL(otherKey, forged, 9, time.Now().Add(time.Hour)).Raw
				}, unsignedByRoot),
				Entry("the CA certificate's own", func() []byte { return storedCRLs()[0].Raw },
					unsignedByRoot),
				Entry("not a CRL", func() []byte { return []byte("junk") }, "parsing the current root CRL"),
			)
		})

		Context("once the root key is offline", func() {
			const yours = "No root key is held, so the root certificate's CRL is not re-issued"

			BeforeEach(func() {
				publishRootCRL(RootCRLValidity)
				Expect(store.DeleteCARootKey(ctx)).To(Succeed())
			})

			It("logs once, at INFO, when the published root CRL expires", func() {
				expires := storedCRLs()[1].NextUpdate.UTC().Format(time.RFC3339)

				restart()

				Expect(logged(yours)).To(Equal(1))
				Expect(logs.String()).To(MatchRegexp(
					`level=INFO msg="` + yours + `[^\n]*Re-signing[^\n]*next_update=` + expires))
				Expect(logged("level=WARN")).To(BeZero())
			})

			const unreadable = "Could not read the root certificate's CRL"

			It("starts with a chain it cannot decode, warning once", func() {
				Expect(store.UpdateCRL(ctx, junkAfterOwn())).To(Succeed())

				next := restart()

				Expect(next.CRLUpdateFailures()).To(Equal(uint64(1)))
				Expect(logged(unreadable)).To(Equal(1))
				Expect(logs.String()).To(MatchRegexp(
					`level=WARN msg="` + unreadable + `.*decoding the published CRL chain`))
				Expect(logged(yours)).To(BeZero())
			})

			It("fails when its context ends while the root CRL is read", func() {
				cancelled, cancel := context.WithCancel(ctx)
				defer cancel()
				crlLoaded := false
				next := newCA()
				next.Storage = storage.NewWithBackend(readHookBackend{
					FilesystemBackend: storage.NewFilesystemBackend(dir),
					onGet: func(key string) error {
						switch {
						case key == storage.KeyCRL:
							crlLoaded = true
						case key == storage.KeyCACert && crlLoaded:
							// The CA is loaded, so this read looks for the root.
							cancel()
						}
						return cancelled.Err()
					},
				}, dir)
				logs.Reset()

				err := next.Init(cancelled)

				Expect(err).To(MatchError(context.Canceled))
				Expect(err).To(MatchError(ContainSubstring("reading the root certificate's CRL")))
				Expect(logged(unreadable)).To(BeZero())
			})

			DescribeTable("says nothing of it",
				func(arrange func() (edit func(*CA))) {
					edit := arrange()
					restart(edit)
					Expect(logged(yours)).To(BeZero())
				},
				Entry("with crl_chain.file set", func() func(*CA) {
					return func(ca *CA) { ca.CRLChainFile = filepath.Join(dir, "chain.pem") }
				}),
				Entry("with crl_chain.urls set", func() func(*CA) {
					return func(ca *CA) { ca.SetCRLChainURLs([]string{"file:///nonexistent/crl.pem"}) }
				}),
				Entry("with no CRL published for the root certificate", func() func(*CA) {
					Expect(store.UpdateCRL(ctx, encodeCRLChain(storedCRLs()[:1]))).To(Succeed())
					return func(*CA) {}
				}),
				Entry("with no certificate above the CA certificate", func() func(*CA) {
					Expect(store.SaveCACert(ctx, EncodeCABundle([]*x509.Certificate{c.CACert}))).To(Succeed())
					return func(*CA) {}
				}),
				// The frontend: the signer is the process that says it.
				Entry("behind an external signer", func() func(*CA) {
					return func(ca *CA) { ca.ExternalSigner = c.CAKey }
				}),
				Entry("with the root key stored", func() func(*CA) {
					keyPEM, err := c.marshalCAKeyForStorage(rootKey)
					Expect(err).NotTo(HaveOccurred())
					Expect(store.SaveCARootKey(ctx, keyPEM)).To(Succeed())
					return func(*CA) {}
				}),
			)
		})
	})

	// expectRepublished checks a publication of the root CRL after
	// publishRootCRL, against the blob and CA CRL number from before it.
	expectRepublished := func(ownBefore *big.Int) {
		GinkgoHelper()
		crls := storedCRLs()
		Expect(crls).To(HaveLen(2))
		Expect(crls[0].CheckSignatureFrom(c.CACert)).To(Succeed())
		Expect(crls[0].Number.Cmp(ownBefore)).To(Equal(1))
		Expect(crls[1].CheckSignatureFrom(root)).To(Succeed())
		Expect(crls[1].Number.Int64()).To(Equal(int64(8)))
		Expect(crls[1].NextUpdate).To(BeTemporally("~", time.Now().Add(RootCRLValidity), time.Minute))
		Expect(crls[1].RevokedCertificateEntries).To(HaveLen(1))
		Expect(crls[1].RevokedCertificateEntries[0].SerialNumber.Int64()).To(Equal(int64(4242)))
		Expect(c.cachedCRL.Raw).To(Equal(crls[0].Raw))
		Expect(c.CRLUpdated()).To(Receive())
	}

	Describe("RefreshRootCRLIfDue", func() {
		expectNoop := func() {
			GinkgoHelper()
			before := storedBlob()
			Expect(c.RefreshRootCRLIfDue(ctx)).To(BeFalse())
			Expect(storedBlob()).To(Equal(before))
		}

		DescribeTable("publishes a root CRL with the next number",
			func(remaining time.Duration) {
				publishRootCRL(remaining)
				own := storedCRLs()[0].Number
				Expect(c.RefreshRootCRLIfDue(ctx)).To(BeTrue())
				expectRepublished(own)
			},
			Entry("with less than RootCRLRefreshBefore remaining", RootCRLRefreshBefore-time.Hour),
			Entry("after it has expired", -48*time.Hour),
		)

		It("does nothing while more than RootCRLRefreshBefore remains", func() {
			publishRootCRL(RootCRLRefreshBefore + time.Hour)
			expectNoop()
		})

		Context("with a root CRL that is due", func() {
			BeforeEach(func() {
				publishRootCRL(time.Hour)
			})

			It("does nothing without a reissuer", func() {
				c.RootCRLReissuer = nil
				expectNoop()
			})

			It("does nothing when the reissuer has no usable key", func() {
				c.RootCRLReissuer = func(context.Context, []byte) ([]byte, error) {
					return nil, errors.Join(errors.New("signer"), ErrNoUsableRootKey)
				}
				expectNoop()
				Expect(c.CRLUpdateFailures()).To(BeZero())
			})

			It("reports any other reissuer failure", func() {
				failure := errors.New("signer unreachable")
				c.RootCRLReissuer = func(context.Context, []byte) ([]byte, error) { return nil, failure }
				before := storedBlob()
				reissued, err := c.RefreshRootCRLIfDue(ctx)
				Expect(err).To(MatchError(failure))
				Expect(reissued).To(BeFalse())
				Expect(storedBlob()).To(Equal(before))
				Expect(c.CRLUpdateFailures()).To(Equal(uint64(1)))
			})

			It("counts no failure when a shutdown ends the re-issue", func() {
				stopping, cancel := context.WithCancel(ctx)
				defer cancel()
				c.RootCRLReissuer = func(ctx context.Context, _ []byte) ([]byte, error) {
					cancel()
					return nil, ctx.Err()
				}
				before := storedBlob()

				reissued, err := c.RefreshRootCRLIfDue(stopping)

				Expect(err).To(MatchError(context.Canceled))
				Expect(reissued).To(BeFalse())
				Expect(storedBlob()).To(Equal(before))
				Expect(c.CRLUpdateFailures()).To(BeZero())
			})

			DescribeTable("stands down when crl_chain maintains the ancestors' CRLs, saying so once",
				func(configure func(*CA)) {
					configure(c)
					expectNoop()
					expectNoop()
					Expect(logged("level=INFO msg=\"Not maintaining the root certificate's CRL")).To(Equal(1))
				},
				Entry("crl_chain.file", func(ca *CA) { ca.CRLChainFile = "/nonexistent/chain.pem" }),
				Entry("crl_chain.urls", func(ca *CA) { ca.SetCRLChainURLs([]string{"file:///nonexistent/crl.pem"}) }),
			)

			It("calls the reissuer with neither the CRL lock nor the CA's mutex held", func() {
				reissue := c.RootCRLReissuer
				c.RootCRLReissuer = func(ctx context.Context, der []byte) ([]byte, error) {
					Expect(c.mu.TryLock()).To(BeTrue())
					c.mu.Unlock()
					Expect(c.Storage.WithLock(ctx, lockNameCRL, func() error { return nil })).To(Succeed())
					return reissue(ctx, der)
				}
				Expect(c.RefreshRootCRLIfDue(ctx)).To(BeTrue())
			})

			It("writes nothing when another replica published the same number first", func() {
				peer := newCA()
				Expect(peer.Init(ctx)).To(Succeed())
				reissue := c.RootCRLReissuer
				var peerBlob []byte
				c.RootCRLReissuer = func(ctx context.Context, der []byte) ([]byte, error) {
					next, err := reissue(ctx, der)
					Expect(peer.RefreshRootCRLIfDue(ctx)).To(BeTrue())
					peerBlob = storedBlob()
					return next, err
				}
				Expect(c.RefreshRootCRLIfDue(ctx)).To(BeFalse())
				Expect(storedBlob()).To(Equal(peerBlob))
			})

			DescribeTable("rejects a result that is not the root certificate's CRL, writing nothing",
				func(result func() []byte, message string) {
					der := result()
					c.RootCRLReissuer = func(context.Context, []byte) ([]byte, error) { return der, nil }
					before := storedBlob()
					reissued, err := c.RefreshRootCRLIfDue(ctx)
					Expect(err).To(MatchError(ContainSubstring(message)))
					Expect(reissued).To(BeFalse())
					Expect(storedBlob()).To(Equal(before))
					Expect(c.CRLUpdateFailures()).To(Equal(uint64(1)))
				},
				Entry("signed by another key", func() []byte {
					key := rootSpecKey(ecdsaKey)
					forged := rootSpecCert(root.Subject.CommonName, key.Public(), nil, key,
						func(t *x509.Certificate) { t.Subject = pkix.Name{}; t.RawSubject = root.RawSubject })
					return signRootCRL(key, forged, 8, time.Now().Add(RootCRLValidity)).Raw
				}, "not signed by the root certificate"),
				Entry("not a CRL", func() []byte { return []byte("junk") }, "parsing"),
			)

			// The CRL refresh runs beside it on the same interval. A fault both meet
			// must count once between them, or one backend restart is the two failures
			// VxCadnoCRLUpdateFailing fires on, and one that only this job meets must
			// count here, or nothing alerts on it.
			DescribeTable("reports stored state it cannot read, counted once between it and the CRL refresh",
				func(corrupt func(), message string, countedHere int) {
					corrupt()
					before := storedBlob()

					reissued, err := c.RefreshRootCRLIfDue(ctx)

					Expect(err).To(MatchError(ContainSubstring(message)))
					Expect(reissued).To(BeFalse())
					Expect(c.CRLUpdateFailures()).To(BeNumerically("==", countedHere))

					_, err = c.RefreshCRLIfDue(ctx, time.Hour)
					Expect(err != nil).To(Equal(countedHere == 0))
					Expect(c.CRLUpdateFailures()).To(Equal(uint64(1)))
					Expect(storedBlob()).To(Equal(before))
				},
				Entry("the CA bundle", func() {
					Expect(store.SaveCACert(ctx, []byte("junk"))).To(Succeed())
				}, "finding the root certificate", 1),
				Entry("the CA certificate's own CRL", func() {
					Expect(store.UpdateCRL(ctx, []byte("junk"))).To(Succeed())
				}, "failed to decode CRL PEM", 0),
				Entry("a CRL further down the chain", func() {
					Expect(store.UpdateCRL(ctx, junkAfterOwn())).To(Succeed())
				}, "decoding the published CRL chain", 1),
			)

			It("counts a backend that answers no read once between it and the CRL refresh", func() {
				down := errors.New("backend is down")
				c.Storage = storage.NewWithBackend(readHookBackend{
					FilesystemBackend: storage.NewFilesystemBackend(dir),
					onGet:             func(string) error { return down },
				}, dir)

				_, err := c.RefreshRootCRLIfDue(ctx)
				Expect(err).To(MatchError(down))
				_, err = c.RefreshCRLIfDue(ctx, time.Hour)
				Expect(err).To(MatchError(down))

				Expect(c.CRLUpdateFailures()).To(Equal(uint64(1)))
			})

			It("counts no failure when a shutdown ends the read of the CA bundle", func() {
				stopping, cancel := context.WithCancel(ctx)
				defer cancel()
				c.Storage = storage.NewWithBackend(readHookBackend{
					FilesystemBackend: storage.NewFilesystemBackend(dir),
					onGet: func(key string) error {
						if key == storage.KeyCACert {
							cancel()
						}
						return stopping.Err()
					},
				}, dir)

				_, err := c.RefreshRootCRLIfDue(stopping)

				Expect(err).To(MatchError(context.Canceled))
				Expect(c.CRLUpdateFailures()).To(BeZero())
			})

			It("counts a chain that stops decoding before the publication as one failure", func() {
				reissue := c.RootCRLReissuer
				var corrupted []byte
				c.RootCRLReissuer = func(ctx context.Context, der []byte) ([]byte, error) {
					next, err := reissue(ctx, der)
					corrupted = junkAfterOwn()
					Expect(store.UpdateCRL(ctx, corrupted)).To(Succeed())
					return next, err
				}
				reissued, err := c.RefreshRootCRLIfDue(ctx)
				Expect(err).To(MatchError(ContainSubstring("decoding the published CRL chain")))
				Expect(reissued).To(BeFalse())
				Expect(storedBlob()).To(Equal(corrupted))
				Expect(c.CRLUpdateFailures()).To(Equal(uint64(1)))
			})
		})

		Context("with a second root in the bundle, listed first", func() {
			It("re-issues the CRL it has the key for and counts no failure", func() {
				otherCRL := publishBoth(time.Hour)
				Expect(c.RefreshRootCRLIfDue(ctx)).To(BeTrue())
				crls := storedCRLs()
				Expect(crls).To(HaveLen(3))
				Expect(crls[1].Raw).To(Equal(otherCRL.Raw))
				Expect(crls[2].Number.Int64()).To(Equal(int64(8)))
				Expect(c.CRLUpdateFailures()).To(BeZero())
			})

			// An import can leave more than one CRL of a root's in the chain.
			It("replaces every copy of its root's CRL with one, where the first was", func() {
				otherCRL := publishBoth(time.Hour)
				crls := storedCRLs()
				own, newest := crls[0], crls[2]
				older := signRootCRL(rootKey, root, 5, time.Now().Add(time.Hour))
				Expect(store.UpdateCRL(ctx,
					encodeCRLChain([]*x509.RevocationList{own, older, otherCRL, newest}))).To(Succeed())

				Expect(c.RefreshRootCRLIfDue(ctx)).To(BeTrue())

				crls = storedCRLs()
				Expect(crls).To(HaveLen(3))
				Expect(crls[0].CheckSignatureFrom(c.CACert)).To(Succeed())
				Expect(crls[0].Number.Cmp(own.Number)).To(Equal(1))
				Expect(crls[1].CheckSignatureFrom(root)).To(Succeed())
				Expect(crls[1].Number.Int64()).To(Equal(int64(8)))
				Expect(crls[2].Raw).To(Equal(otherCRL.Raw))
			})

			It("leaves alone a due CRL it has no key for, without failing", func() {
				publishBoth(RootCRLValidity)
				expectNoop()
				Expect(c.CRLUpdateFailures()).To(BeZero())
			})
		})

		It("does not create a root CRL where none is published, warning once", func() {
			Expect(store.UpdateCRL(ctx, encodeCRLChain(storedCRLs()[:1]))).To(Succeed())
			expectNoop()
			expectNoop()
			Expect(logged("level=WARN msg=\"No CRL is published for the root certificate")).To(Equal(1))
		})

		// Without a root key there is nothing to re-issue with, and the missing
		// CRL is as much a problem.
		It("warns once of a missing root CRL without a reissuer", func() {
			c.RootCRLReissuer = nil
			Expect(store.UpdateCRL(ctx, encodeCRLChain(storedCRLs()[:1]))).To(Succeed())
			expectNoop()
			expectNoop()
			Expect(logged("level=WARN msg=\"No CRL is published for the root certificate")).To(Equal(1))
		})

		It("says nothing without a reissuer while crl_chain maintains the CRLs", func() {
			c.RootCRLReissuer = nil
			c.CRLChainFile = "/nonexistent/chain.pem"
			Expect(store.UpdateCRL(ctx, encodeCRLChain(storedCRLs()[:1]))).To(Succeed())
			logs.Reset()
			expectNoop()
			Expect(logs.String()).To(BeEmpty())
		})

		DescribeTable("names, once, each root that has no published CRL",
			func(publishOwn bool, names []string, unnamed []string) {
				key := rootSpecKey(ecdsaKey)
				other := rootSpecCert("other root", key.Public(), nil, key)
				Expect(store.SaveCACert(ctx, EncodeCABundle([]*x509.Certificate{c.CACert, other, root}))).To(Succeed())
				if !publishOwn {
					Expect(store.UpdateCRL(ctx, encodeCRLChain(storedCRLs()[:1]))).To(Succeed())
				}
				logs.Reset()

				expectNoop()
				expectNoop()

				Expect(logged("level=WARN")).To(Equal(1))
				for _, name := range names {
					Expect(logs.String()).To(ContainSubstring(name))
				}
				for _, name := range unnamed {
					Expect(logs.String()).NotTo(ContainSubstring(name))
				}
			},
			Entry("one of two", true, []string{"CN=other root"}, []string{"Puppet Root CA:"}),
			Entry("both", false, []string{"CN=other root", "Puppet Root CA:"}, []string{}),
		)

		It("says nothing when there is no root above the CA certificate", func() {
			Expect(store.SaveCACert(ctx, EncodeCABundle([]*x509.Certificate{c.CACert}))).To(Succeed())
			logs.Reset()
			expectNoop()
			Expect(logs.String()).To(BeEmpty())
		})

		It("works through a frontend whose CA key is remote", func() {
			frontend := newCA()
			frontend.ExternalSigner = c.CAKey
			Expect(frontend.Init(ctx)).To(Succeed())
			frontend.RootCRLReissuer = c.RootCRLReissuer
			publishRootCRL(time.Hour)

			Expect(frontend.RefreshRootCRLIfDue(ctx)).To(BeTrue())
			Expect(storedCRLs()[1].Number.Int64()).To(Equal(int64(8)))
		})
	})

	Describe("ReissueRootCRLNow", func() {
		It("re-issues a root CRL with years left and returns its expiry", func() {
			publishRootCRL(RootCRLValidity)
			own := storedCRLs()[0].Number
			nextUpdate, err := c.ReissueRootCRLNow(ctx)
			Expect(err).NotTo(HaveOccurred())
			expectRepublished(own)
			Expect(nextUpdate).To(Equal(storedCRLs()[1].NextUpdate))
		})

		// onReissue runs after the root CRL is signed and before it is
		// published, where no lock is held.
		onReissue := func(meanwhile func()) {
			reissue := c.RootCRLReissuer
			c.RootCRLReissuer = func(ctx context.Context, der []byte) ([]byte, error) {
				next, err := reissue(ctx, der)
				meanwhile()
				return next, err
			}
		}

		It("keeps a revocation that lands between the re-issue and the publication", func() {
			publishRootCRL(RootCRLValidity)
			leaf, err := c.Generate(ctx, "agent.example.com", nil)
			Expect(err).NotTo(HaveOccurred())
			block, _ := pem.Decode(leaf.CertificatePEM)
			cert, err := x509.ParseCertificate(block.Bytes)
			Expect(err).NotTo(HaveOccurred())
			onReissue(func() {
				Expect(c.Revoke(ctx, "agent.example.com")).To(Equal(1))
			})

			_, err = c.ReissueRootCRLNow(ctx)
			Expect(err).NotTo(HaveOccurred())

			crls := storedCRLs()
			Expect(crls).To(HaveLen(2))
			Expect(crls[0].CheckSignatureFrom(c.CACert)).To(Succeed())
			Expect(crls[0].RevokedCertificateEntries).To(ConsistOf(
				HaveField("SerialNumber", Equal(cert.SerialNumber))))
			Expect(crls[1].CheckSignatureFrom(root)).To(Succeed())
			Expect(crls[1].Number.Int64()).To(Equal(int64(8)))
		})

		It("writes nothing and reports the peer's expiry when a peer publishes a higher number first", func() {
			publishRootCRL(RootCRLValidity)
			var (
				peer        *x509.RevocationList
				afterPeer   []byte
				peerExpires = time.Now().Add(100 * 24 * time.Hour)
			)
			onReissue(func() {
				peer = signRootCRL(rootKey, root, 20, peerExpires)
				Expect(store.UpdateCRL(ctx,
					encodeCRLChain([]*x509.RevocationList{storedCRLs()[0], peer}))).To(Succeed())
				afterPeer = storedBlob()
			})

			nextUpdate, err := c.ReissueRootCRLNow(ctx)

			Expect(err).NotTo(HaveOccurred())
			Expect(nextUpdate).To(Equal(peer.NextUpdate))
			Expect(storedBlob()).To(Equal(afterPeer))
		})

		It("fails when the root CRL is removed between the re-issue and the publication", func() {
			publishRootCRL(RootCRLValidity)
			var stripped []byte
			onReissue(func() {
				Expect(store.UpdateCRL(ctx, encodeCRLChain(storedCRLs()[:1]))).To(Succeed())
				stripped = storedBlob()
			})

			nextUpdate, err := c.ReissueRootCRLNow(ctx)

			Expect(err).To(MatchError(ContainSubstring("removed from the published chain meanwhile")))
			Expect(nextUpdate).To(BeZero())
			Expect(storedBlob()).To(Equal(stripped))
		})

		It("passes over the CRL of a root it has no key for", func() {
			otherCRL := publishBoth(RootCRLValidity)

			nextUpdate, err := c.ReissueRootCRLNow(ctx)

			Expect(err).NotTo(HaveOccurred())
			crls := storedCRLs()
			Expect(crls).To(HaveLen(3))
			Expect(crls[1].Raw).To(Equal(otherCRL.Raw))
			Expect(crls[2].CheckSignatureFrom(root)).To(Succeed())
			Expect(crls[2].Number.Int64()).To(Equal(int64(8)))
			Expect(nextUpdate).To(Equal(crls[2].NextUpdate))
		})

		expectRefused := func(match OmegaMatcher) {
			GinkgoHelper()
			before := storedBlob()
			nextUpdate, err := c.ReissueRootCRLNow(ctx)
			Expect(err).To(match)
			Expect(nextUpdate).To(BeZero())
			Expect(storedBlob()).To(Equal(before))
		}

		It("refuses without a usable root key", func() {
			c.RootCRLReissuer = nil
			expectRefused(MatchError(ErrNoUsableRootKey))
		})

		// The key is usable, so what stops the re-issue is that there is nothing
		// of its root's to re-issue, whatever else is published.
		It("refuses as none published when only another root's CRL is", func() {
			key := rootSpecKey(ecdsaKey)
			other := rootSpecCert("other root", key.Public(), nil, key)
			otherCRL := signRootCRL(key, other, 3, time.Now().Add(RootCRLValidity))
			Expect(store.SaveCACert(ctx, EncodeCABundle([]*x509.Certificate{c.CACert, other, root}))).To(Succeed())
			Expect(store.UpdateCRL(ctx,
				encodeCRLChain([]*x509.RevocationList{storedCRLs()[0], otherCRL}))).To(Succeed())
			c.RootCRLReissuer = nil
			Expect(c.setUpRootCRLReissue(ctx)).To(Succeed())

			expectRefused(MatchError(ErrNoRootCRLPublished))
		})

		It("refuses when no root CRL is published", func() {
			Expect(store.UpdateCRL(ctx, encodeCRLChain(storedCRLs()[:1]))).To(Succeed())
			expectRefused(And(
				MatchError(ErrNoRootCRLPublished),
				MatchError(ContainSubstring("no CRL is published for the root certificate"))))
		})

		DescribeTable("refuses while crl_chain maintains the ancestors' CRLs",
			func(configure func(*CA)) {
				configure(c)
				expectRefused(MatchError(ErrRootCRLMaintainedByCRLChain))
			},
			Entry("crl_chain.file", func(ca *CA) { ca.CRLChainFile = "/nonexistent/chain.pem" }),
			Entry("crl_chain.urls", func(ca *CA) { ca.SetCRLChainURLs([]string{"file:///nonexistent/crl.pem"}) }),
		)

		It("reports a reissuer failure", func() {
			failure := errors.New("signer unreachable")
			c.RootCRLReissuer = func(context.Context, []byte) ([]byte, error) { return nil, failure }
			expectRefused(MatchError(failure))
		})

		It("passes the reissuer the published root CRL", func() {
			var got []byte
			reissue := c.RootCRLReissuer
			c.RootCRLReissuer = func(ctx context.Context, der []byte) ([]byte, error) {
				got = der
				return reissue(ctx, der)
			}
			published := storedCRLs()[1].Raw
			_, err := c.ReissueRootCRLNow(ctx)
			Expect(err).NotTo(HaveOccurred())
			Expect(got).To(Equal(published))
			block, _ := pem.Decode(storedBlob())
			Expect(block.Bytes).NotTo(Equal(published))
		})
	})
})
