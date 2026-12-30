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
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"path/filepath"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/gbytes"

	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/config"
	"github.com/voxpupuli/vx-cadno/internal/signer"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

// publishedCRLs returns the root certificate of store's bundle, the published
// CRL chain, and the position of that root's CRL in it.
func publishedCRLs(store *storage.StorageService) (*x509.Certificate, []*x509.RevocationList, int) {
	GinkgoHelper()
	ctx := context.Background()
	bundlePEM, err := store.GetCACert(ctx)
	Expect(err).NotTo(HaveOccurred())
	bundle, err := ca.ParseCABundle(bundlePEM)
	Expect(err).NotTo(HaveOccurred())
	root := bundle[len(bundle)-1]

	blob, err := store.GetCRL(ctx)
	Expect(err).NotTo(HaveOccurred())
	var chain []*x509.RevocationList
	at := -1
	for block, rest := pem.Decode(blob); block != nil; block, rest = pem.Decode(rest) {
		crl, err := x509.ParseRevocationList(block.Bytes)
		Expect(err).NotTo(HaveOccurred())
		if bytes.Equal(crl.RawIssuer, root.RawSubject) {
			at = len(chain)
		}
		chain = append(chain, crl)
	}
	Expect(at).To(BeNumerically(">=", 0), "no CRL of the root certificate is published")
	return root, chain, at
}

func publishedRootCRL(store *storage.StorageService) *x509.RevocationList {
	GinkgoHelper()
	_, chain, at := publishedCRLs(store)
	return chain[at]
}

// makeRootCRLDue replaces the published root CRL with one that has a day left.
func makeRootCRLDue(store *storage.StorageService) {
	GinkgoHelper()
	ctx := context.Background()
	root, chain, at := publishedCRLs(store)

	keyPEM, err := store.GetCARootKey(ctx)
	Expect(err).NotTo(HaveOccurred())
	block, _ := pem.Decode(keyPEM)
	Expect(block).NotTo(BeNil())
	var key any
	if block.Type == "EC PRIVATE KEY" {
		key, err = x509.ParseECPrivateKey(block.Bytes)
	} else {
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	}
	Expect(err).NotTo(HaveOccurred())

	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(chain[at].Number.Int64() + 1),
		ThisUpdate: time.Now().Add(-time.Hour),
		NextUpdate: time.Now().Add(24 * time.Hour),
	}, root, key.(crypto.Signer))
	Expect(err).NotTo(HaveOccurred())
	chain[at], err = x509.ParseRevocationList(der)
	Expect(err).NotTo(HaveOccurred())

	var blob []byte
	for _, crl := range chain {
		blob = append(blob, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crl.Raw})...)
	}
	Expect(store.UpdateCRL(ctx, blob)).To(Succeed())
}

// newTwoTierTestCA bootstraps a root and a CA certificate in a fresh filesystem
// store, as a first start does.
func newTwoTierTestCA() (*ca.CA, *storage.StorageService) {
	GinkgoHelper()
	dir := GinkgoT().TempDir()
	bootstrapCAInDir(dir, "puppet.test")
	store := storage.New(dir)
	c := ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
	Expect(c.Init(context.Background())).To(Succeed())
	return c, store
}

// beRenewed matches a root CRL that has been re-issued since makeRootCRLDue.
func beRenewed() OmegaMatcher {
	return HaveField("NextUpdate", BeTemporally(">", time.Now().Add(365*24*time.Hour)))
}

var _ = Describe("refreshRootCRLOnce, the root CRL refresh pass", func() {
	const (
		reissuedLine = "Root CRL refreshed"
		idleLine     = "Root CRL refresh check: nothing to do"
		failedLine   = "Root CRL refresh check failed"
		stoppedLine  = "Root CRL refresh check stopped by shutdown"
	)

	pass := func(ctx context.Context, c *ca.CA) string {
		return captureLogs(slog.LevelDebug, func() { refreshRootCRLOnce(ctx, c) })
	}

	It("re-issues a due root CRL and says so at INFO", func() {
		c, store := newTwoTierTestCA()
		makeRootCRLDue(store)

		out := pass(context.Background(), c)

		Expect(out).To(ContainSubstring(`level=INFO msg="` + reissuedLine))
		Expect(publishedRootCRL(store)).To(beRenewed())
	})

	It("says at DEBUG that there was nothing to do while the root CRL is current", func() {
		c, _ := newTwoTierTestCA()

		out := pass(context.Background(), c)

		Expect(out).To(ContainSubstring(`level=DEBUG msg="` + idleLine))
		Expect(out).NotTo(ContainSubstring(reissuedLine))
	})

	It("does not warn when there is no root key for a due root CRL", func() {
		c, store := newTwoTierTestCA()
		makeRootCRLDue(store)
		c.RootCRLReissuer = func(context.Context, []byte) ([]byte, error) {
			return nil, fmt.Errorf("remote: %w", ca.ErrNoUsableRootKey)
		}

		out := pass(context.Background(), c)

		Expect(out).To(ContainSubstring(`level=DEBUG msg="` + idleLine))
		Expect(out).NotTo(ContainSubstring("level=WARN"))
	})

	It("warns when a re-issue fails", func() {
		c, store := newTwoTierTestCA()
		makeRootCRLDue(store)
		c.RootCRLReissuer = func(context.Context, []byte) ([]byte, error) {
			return nil, errors.New("simulated signer failure")
		}

		out := pass(context.Background(), c)

		Expect(out).To(ContainSubstring(`level=WARN msg="` + failedLine))
		Expect(out).To(ContainSubstring("simulated signer failure"))
		Expect(out).NotTo(ContainSubstring(stoppedLine))
	})

	It("logs a pass that a shutdown ended as stopped, not failed", func() {
		c, store := newTwoTierTestCA()
		makeRootCRLDue(store)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		c.RootCRLReissuer = func(ctx context.Context, _ []byte) ([]byte, error) {
			cancel()
			return nil, ctx.Err()
		}

		out := pass(ctx, c)

		Expect(out).To(ContainSubstring(stoppedLine))
		Expect(out).NotTo(ContainSubstring(failedLine))
	})
})

var _ = Describe("runRootCRLRefresher, the root CRL refresh job", func() {
	It("re-issues at startup and returns after context cancellation", func() {
		c, store := newTwoTierTestCA()
		makeRootCRLDue(store)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer GinkgoRecover()
			runRootCRLRefresher(ctx, c, time.Hour)
			close(done)
		}()

		Eventually(func() *x509.RevocationList { return publishedRootCRL(store) }).
			WithTimeout(10 * time.Second).Should(beRenewed())

		cancel()
		Eventually(done).Should(BeClosed())
	})
})

var _ = Describe("backgroundJobs and the root CRL", func() {
	It("runs the root CRL job exactly when it runs the CRL refresh job", func() {
		Expect(jobNames(&serverConfig{})).To(ContainElements(jobCRLRefresh, jobRootCRLRefresh))
		names := jobNames(&serverConfig{DisableCRLRefresh: true})
		Expect(names).NotTo(ContainElement(jobCRLRefresh))
		Expect(names).NotTo(ContainElement(jobRootCRLRefresh))
	})
})

var _ = Describe("the signer's root CRL re-issue function", func() {
	// SQLite, so that a function that reached for the closed store would fail.
	signerConfig := func() *serverConfig {
		dir := GinkgoT().TempDir()
		cfg := &serverConfig{
			CADir:    dir,
			Hostname: "ca.example.test",
			StorageConfig: config.StorageConfig{
				StorageBackend: "sqlite",
				SQLDSN:         filepath.Join(dir, "ca.db"),
			},
		}
		cfg.CAKeyAlgo = "ecdsa"
		cfg.CAKeySize = 256
		return cfg
	}

	It("re-issues the root CRL with the store closed", func(ctx SpecContext) {
		cfg := signerConfig()
		_, rt, reissue, err := initSignerKey(ctx, cfg)
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(rt.Close)
		Expect(reissue).NotTo(BeNil())

		reader, err := resolveRuntime(ctx, cfg, true)
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(reader.Close)
		current := publishedRootCRL(reader.Store)

		der, err := reissue(current.Raw)

		Expect(err).NotTo(HaveOccurred())
		next, err := x509.ParseRevocationList(der)
		Expect(err).NotTo(HaveOccurred())
		Expect(next.Number.Int64()).To(Equal(current.Number.Int64() + 1))
	})

	It("rejects a CRL that no root certificate signed", func(ctx SpecContext) {
		cfg := signerConfig()
		_, rt, reissue, err := initSignerKey(ctx, cfg)
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(rt.Close)
		reader, err := resolveRuntime(ctx, cfg, true)
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(reader.Close)
		_, chain, at := publishedCRLs(reader.Store)

		// The CA certificate's own CRL, which the root key did not sign.
		_, err = reissue(chain[1-at].Raw)

		Expect(err).To(MatchError(ContainSubstring("signed by no root certificate in the bundle")))
		Expect(errors.Is(err, signer.ErrNoRootKey)).To(BeFalse())
	})

	It("is nil when the store has no root key", func(ctx SpecContext) {
		_, store := newRefresherTestCA()
		cfg := &serverConfig{CADir: store.CADir(), Hostname: "puppet.test"}

		key, rt, reissue, err := initSignerKey(ctx, cfg)

		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(rt.Close)
		Expect(key).NotTo(BeNil())
		Expect(reissue).To(BeNil())
	})

	// Identical, not merely matching: net/rpc carries only the text, and the
	// frontend compares it whole.
	It("maps ca.ErrNoUsableRootKey to a bare signer.ErrNoRootKey", func() {
		reissue := signerRootCRLReissueFunc(func(context.Context, []byte) ([]byte, error) {
			return nil, fmt.Errorf("%w: the CRL is another root's", ca.ErrNoUsableRootKey)
		})

		crl, err := reissue([]byte("current"))

		Expect(err).To(BeIdenticalTo(signer.ErrNoRootKey))
		Expect(crl).To(BeNil())
	})

	It("passes any other failure on unchanged", func() {
		boom := errors.New("simulated failure")
		reissue := signerRootCRLReissueFunc(func(context.Context, []byte) ([]byte, error) { return nil, boom })

		_, err := reissue([]byte("current"))

		Expect(err).To(BeIdenticalTo(boom))
	})
})

var _ = Describe("the frontend's root CRL reissuer", func() {
	It("hands the current CRL to the signer and returns its answer", func() {
		var got []byte
		reissuer := remoteRootCRLReissuer(func(_ context.Context, current []byte) ([]byte, error) {
			got = current
			return []byte("re-issued"), nil
		})

		Expect(reissuer(context.Background(), []byte("current"))).To(Equal([]byte("re-issued")))
		Expect(got).To(Equal([]byte("current")))
	})

	It("maps signer.ErrNoRootKey to ca.ErrNoUsableRootKey", func() {
		reissuer := remoteRootCRLReissuer(func(context.Context, []byte) ([]byte, error) {
			return nil, fmt.Errorf("remote: %w", signer.ErrNoRootKey)
		})

		_, err := reissuer(context.Background(), []byte("current"))

		Expect(err).To(MatchError(ca.ErrNoUsableRootKey))
		Expect(err).To(MatchError(signer.ErrNoRootKey))
	})

	It("passes any other failure on unchanged", func() {
		boom := errors.New("simulated failure")
		reissuer := remoteRootCRLReissuer(func(context.Context, []byte) ([]byte, error) { return nil, boom })

		_, err := reissuer(context.Background(), []byte("current"))

		Expect(err).To(BeIdenticalTo(boom))
		Expect(errors.Is(err, ca.ErrNoUsableRootKey)).To(BeFalse())
	})
})

// The wiring in main.go, which nothing short of running the server reaches.
var _ = Describe("the root CRL in a running server", func() {
	var caDir string

	BeforeEach(func() {
		caDir = GinkgoT().TempDir()
		bootstrapCAInDir(caDir, "ca.example.com")
		makeRootCRLDue(storage.New(caDir))
	})

	eventuallyRenewed := func() {
		GinkgoHelper()
		Eventually(func() *x509.RevocationList { return publishedRootCRL(storage.New(caDir)) }).
			WithTimeout(30 * time.Second).WithPolling(250 * time.Millisecond).Should(beRenewed())
	}

	It("is re-issued by the frontend through the signer process", func() {
		// The last assignment of a variable wins in exec.Cmd.Env.
		tree := startProcessTree("VX_CADNO_CADIR=" + caDir)

		eventuallyRenewed()
		// The log line follows the write to the store.
		Eventually(tree.out).Should(gbytes.Say("Root CRL refreshed"))
	})

	It("is re-issued by a single-process server", func() {
		clearServerEnv()
		DeferCleanup(slog.SetDefault, slog.Default())

		startServe(serveConfig(caDir, GinkgoT().TempDir(), "127.0.0.1", freeLoopbackPort(), false))

		eventuallyRenewed()
	})
})

// A store with no root key is the ordinary state of an externally rooted or
// single-tier deployment, and nothing about it is worth a warning from any
// process of the default tree.
var _ = Describe("the process tree with no root key", func() {
	DescribeTable("runs a root CRL refresh round without warning of the root key or its CRL",
		func(arrange func(caDir string)) {
			caDir := GinkgoT().TempDir()
			arrange(caDir)

			tree := startProcessTree("VX_CADNO_CADIR="+caDir, "VX_CADNO_VERBOSITY=1")

			// The frontend's first pass, after both processes have initialised.
			Eventually(tree.out, 30*time.Second).Should(gbytes.Say("Root CRL refresh check: nothing to do"))
			Expect(string(tree.out.Contents())).NotTo(
				MatchRegexp(`(?i)level=WARN [^\n]*root (key|certificate|crl)`))
		},
		// The root CRL is due, so the frontend asks the signer for a re-issue.
		Entry("externally rooted", func(caDir string) {
			bootstrapCAInDir(caDir, "ca.example.com")
			store := storage.New(caDir)
			makeRootCRLDue(store)
			Expect(store.DeleteCARootKey(context.Background())).To(Succeed())
		}),
		Entry("single-tier", func(caDir string) {
			Expect(testutil.SeedSingleTierCA(context.Background(), storage.New(caDir), "ca.example.com")).To(Succeed())
		}),
	)
})
