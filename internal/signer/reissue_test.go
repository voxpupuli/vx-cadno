// Copyright (C) 2026 Trevor Vaughan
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

package signer

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/rpc"
	"strings"
	"sync/atomic"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/boundedfile"
)

// serveOverSocketpair serves svc over a real socketpair, the transport the
// launcher gives the two processes, and returns a RemoteSigner for it.
func serveOverSocketpair(svc *Service) *RemoteSigner {
	GinkgoHelper()
	signerEnd, frontendEnd, err := Socketpair()
	Expect(err).NotTo(HaveOccurred())
	// FileConn dups the descriptor, so both files are closed here.
	defer signerEnd.Close()
	defer frontendEnd.Close()
	serverConn, err := net.FileConn(signerEnd)
	Expect(err).NotTo(HaveOccurred())
	clientConn, err := net.FileConn(frontendEnd)
	Expect(err).NotTo(HaveOccurred())

	server := rpc.NewServer()
	Expect(server.RegisterName("Signer", svc)).To(Succeed())
	go server.ServeConn(serverConn)

	rs := NewRemoteSigner(clientConn, nil)
	DeferCleanup(rs.Close)
	return rs
}

var _ = Describe("root CRL re-issue through the signer", func() {
	var (
		calls    atomic.Int32
		received chan []byte
		echo     RootCRLReissueFunc
	)

	BeforeEach(func() {
		calls.Store(0)
		received = make(chan []byte, 1)
		echo = func(current []byte) ([]byte, error) {
			calls.Add(1)
			received <- current
			return []byte("re-issued"), nil
		}
	})

	It("hands the request bytes to the served function and returns its result", func(ctx SpecContext) {
		rs := serveOverSocketpair(&Service{reissue: echo})

		crl, err := rs.ReissueRootCRL(ctx, []byte("current root CRL"))

		Expect(err).NotTo(HaveOccurred())
		Expect(crl).To(Equal([]byte("re-issued")))
		Expect(received).To(Receive(Equal([]byte("current root CRL"))))
		Expect(calls.Load()).To(Equal(int32(1)))
	})

	It("accepts a request of exactly the size bound", func(ctx SpecContext) {
		rs := serveOverSocketpair(&Service{reissue: echo})
		current := bytes.Repeat([]byte{'a'}, boundedfile.MaxCRLBytes)

		Expect(rs.ReissueRootCRL(ctx, current)).To(Equal([]byte("re-issued")))
		Expect(received).To(Receive(HaveLen(boundedfile.MaxCRLBytes)))
	})

	It("reports ErrNoRootKey when the signer has no function", func(ctx SpecContext) {
		rs := serveOverSocketpair(&Service{})

		crl, err := rs.ReissueRootCRL(ctx, []byte("current root CRL"))

		Expect(err).To(MatchError(ErrNoRootKey))
		Expect(crl).To(BeNil())
	})

	// net/rpc keeps only the text, so wrapping would hide the sentinel.
	It("reports ErrNoRootKey when the served function wraps it", func(ctx SpecContext) {
		rs := serveOverSocketpair(&Service{reissue: func([]byte) ([]byte, error) {
			return nil, fmt.Errorf("not this root's CRL: %w", ErrNoRootKey)
		}})

		crl, err := rs.ReissueRootCRL(ctx, []byte("current root CRL"))

		Expect(err).To(MatchError(ErrNoRootKey))
		Expect(crl).To(BeNil())
	})

	It("carries the function's own error, which is not ErrNoRootKey", func(ctx SpecContext) {
		rs := serveOverSocketpair(&Service{reissue: func([]byte) ([]byte, error) {
			// Contains the sentinel's text without being it, so a client
			// that matched on a substring would fail here.
			return []byte("partial"), errors.New("checking: " + ErrNoRootKey.Error() + " for this CRL")
		}})

		crl, err := rs.ReissueRootCRL(ctx, []byte("current root CRL"))

		Expect(err).To(MatchError(ContainSubstring("checking: signer holds no usable root key for this CRL")))
		Expect(errors.Is(err, ErrNoRootKey)).To(BeFalse())
		Expect(crl).To(BeNil())
	})

	// The same audit record a refused signing request leaves. Without a root key
	// there is nothing to refuse, whatever the frontend offers.
	DescribeTable("audits a request it refuses, but only while it has a root key",
		func(size int, rootKey bool) {
			var logs bytes.Buffer
			orig := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			DeferCleanup(slog.SetDefault, orig)

			svc := &Service{}
			if rootKey {
				svc.reissue = echo
			}

			var resp ReissueRootCRLResponse
			err := svc.ReissueRootCRL(&ReissueRootCRLRequest{Current: make([]byte, size)}, &resp)

			if !rootKey {
				Expect(err).To(BeIdenticalTo(ErrNoRootKey))
				Expect(logs.String()).To(BeEmpty())
				return
			}
			Expect(err).To(HaveOccurred())
			Expect(err).NotTo(MatchError(ErrNoRootKey))
			Expect(logs.String()).To(ContainSubstring("level=WARN"))
			Expect(logs.String()).To(ContainSubstring("event=signer.request_refused"))
		},
		Entry("empty", 0, true),
		Entry("over the size bound", boundedfile.MaxCRLBytes+1, true),
		Entry("empty, no root key", 0, false),
		Entry("over the size bound, no root key", boundedfile.MaxCRLBytes+1, false),
	)

	// A CRL the function will not sign is a request the frontend never makes.
	DescribeTable("audits a CRL the function rejects, and only that",
		func(failure error, audited bool) {
			var logs bytes.Buffer
			orig := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			DeferCleanup(slog.SetDefault, orig)
			svc := &Service{reissue: func([]byte) ([]byte, error) { return nil, failure }}

			var resp ReissueRootCRLResponse
			Expect(svc.ReissueRootCRL(&ReissueRootCRLRequest{Current: []byte("current")}, &resp)).
				To(MatchError(ContainSubstring(cmp.Or(errors.Unwrap(failure), failure).Error())))

			if audited {
				Expect(logs.String()).To(And(
					ContainSubstring("level=WARN"),
					ContainSubstring("event=signer.request_refused"),
					ContainSubstring(failure.Error())))
			} else {
				Expect(logs.String()).To(BeEmpty())
			}
		},
		Entry("rejected", errors.New("signed by no root certificate"), true),
		Entry("no root key", ErrNoRootKey, false),
		Entry("no root key, wrapped", fmt.Errorf("not this root's: %w", ErrNoRootKey), false),
	)

	// A request too big for the pipe holds net/rpc's send lock until the signer
	// reads it, which it may never do.
	It("times a signature out while a re-issue request is stuck in the send", func(ctx SpecContext) {
		// net.Pipe buffers nothing, and nothing reads the other end.
		unread, conn := net.Pipe()
		DeferCleanup(unread.Close)
		rs := NewRemoteSigner(conn, nil)
		DeferCleanup(rs.Close)
		rs.timeout = 50 * time.Millisecond
		_, err := rs.ReissueRootCRL(ctx, []byte("current root CRL"))
		Expect(err).To(MatchError(ErrSignTimeout))

		digest := sha256.Sum256([]byte("test data"))
		_, err = rs.Sign(rand.Reader, digest[:], crypto.SHA256)

		Expect(err).To(MatchError(ErrSignTimeout))
	}, SpecTimeout(5*time.Second))

	DescribeTable("refuses a request before the function sees it",
		func(ctx SpecContext, size int, want string) {
			rs := serveOverSocketpair(&Service{reissue: echo})

			crl, err := rs.ReissueRootCRL(ctx, make([]byte, size))

			Expect(err).To(MatchError(ContainSubstring(want)))
			Expect(errors.Is(err, ErrNoRootKey)).To(BeFalse())
			Expect(crl).To(BeNil())
			Expect(calls.Load()).To(BeZero())
		},
		Entry("empty", 0, "the root CRL to re-issue is empty"),
		Entry("over the size bound", boundedfile.MaxCRLBytes+1,
			"the root CRL to re-issue is 4194305 bytes, over the limit of 4194304"),
	)

	It("sends nothing when the context is already cancelled", func() {
		rs := serveOverSocketpair(&Service{reissue: echo})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := rs.ReissueRootCRL(ctx, []byte("current root CRL"))

		Expect(err).To(MatchError(context.Canceled))
		Consistently(calls.Load, 100*time.Millisecond).Should(BeZero())
	})

	Context("against a signer that does not answer", func() {
		var (
			entered, release chan struct{}
			rs               *RemoteSigner
		)

		BeforeEach(func() {
			entered = make(chan struct{})
			release = make(chan struct{})
			// Locals, so the handler never reads the variables a later spec
			// reassigns.
			in, out := entered, release
			rs = serveOverSocketpair(&Service{reissue: func([]byte) ([]byte, error) {
				close(in)
				<-out
				return nil, nil
			}})
			DeferCleanup(func() { close(out) })
		})

		It("gives up after the signing timeout", func(ctx SpecContext) {
			rs.timeout = 50 * time.Millisecond

			_, err := rs.ReissueRootCRL(ctx, []byte("current root CRL"))

			Expect(err).To(MatchError(ErrSignTimeout))
		}, SpecTimeout(5*time.Second))

		It("stops waiting when the context is cancelled", func() {
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				defer GinkgoRecover()
				_, err := rs.ReissueRootCRL(ctx, []byte("current root CRL"))
				done <- err
			}()
			Eventually(entered).Should(BeClosed())

			cancel()

			Eventually(done).Should(Receive(MatchError(context.Canceled)))
		})
	})

	// The root key has signed something: the signer is the only process that
	// can say so where the frontend does not publish the result.
	Describe("the record of a signature", func() {
		var logs *bytes.Buffer

		BeforeEach(func() {
			logs = &bytes.Buffer{}
			orig := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
			DeferCleanup(slog.SetDefault, orig)
		})

		// records returns the captured lines saying a root CRL was signed.
		records := func() []string {
			var out []string
			for line := range strings.SplitSeq(logs.String(), "\n") {
				if strings.Contains(line, "Re-issued the root certificate's CRL") {
					out = append(out, line)
				}
			}
			return out
		}

		served := func(result []byte, failure error) *Service {
			return &Service{reissue: func([]byte) ([]byte, error) { return result, failure }}
		}

		It("is one INFO line with the CRL's number and entry count", func() {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			Expect(err).NotTo(HaveOccurred())
			issuer := &x509.Certificate{
				Subject: pkix.Name{CommonName: "root"}, KeyUsage: x509.KeyUsageCRLSign, SubjectKeyId: []byte{1},
			}
			nextUpdate := time.Date(2031, 1, 2, 3, 4, 5, 0, time.UTC)
			der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
				Number:     big.NewInt(8),
				ThisUpdate: nextUpdate.Add(-time.Hour),
				NextUpdate: nextUpdate,
				RevokedCertificateEntries: []x509.RevocationListEntry{
					{SerialNumber: big.NewInt(4242), RevocationTime: nextUpdate.Add(-2 * time.Hour)},
				},
			}, issuer, key)
			Expect(err).NotTo(HaveOccurred())

			var resp ReissueRootCRLResponse
			Expect(served(der, nil).ReissueRootCRL(&ReissueRootCRLRequest{Current: []byte("current")}, &resp)).To(Succeed())

			Expect(records()).To(HaveLen(1))
			Expect(records()[0]).To(And(
				ContainSubstring("level=INFO"),
				ContainSubstring("number=8 "),
				ContainSubstring("revoked_entries=1 "),
				ContainSubstring("next_update=2031-01-02T03:04:05Z")))
		})

		It("is still made, with the size, for a result that does not parse", func() {
			var resp ReissueRootCRLResponse
			Expect(served([]byte("re-issued"), nil).ReissueRootCRL(
				&ReissueRootCRLRequest{Current: []byte("current")}, &resp)).To(Succeed())

			Expect(resp.CRL).To(Equal([]byte("re-issued")))
			Expect(records()).To(HaveLen(1))
			Expect(records()[0]).To(ContainSubstring("bytes=9"))
		})

		DescribeTable("is not made when nothing was signed",
			func(svc func() *Service, current []byte) {
				var resp ReissueRootCRLResponse
				Expect(svc().ReissueRootCRL(&ReissueRootCRLRequest{Current: current}, &resp)).NotTo(Succeed())
				Expect(records()).To(BeEmpty())
			},
			Entry("no root key", func() *Service { return &Service{} }, []byte("current")),
			Entry("the function refuses", func() *Service { return served(nil, errors.New("refused")) }, []byte("current")),
			Entry("an empty request", func() *Service { return served([]byte("re-issued"), nil) }, []byte(nil)),
		)
	})

	It("leaves Sign working with the CA key beside a re-issue function", func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		Expect(err).NotTo(HaveOccurred())
		rs := serveOverSocketpair(&Service{key: key, reissue: echo})
		digest := sha256.Sum256([]byte("test data"))

		sig, err := rs.Sign(rand.Reader, digest[:], crypto.SHA256)

		Expect(err).NotTo(HaveOccurred())
		Expect(ecdsa.VerifyASN1(&key.PublicKey, digest[:], sig)).To(BeTrue())
		Expect(calls.Load()).To(BeZero())
	})
})
