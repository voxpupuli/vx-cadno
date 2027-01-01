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

package api_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/api"
	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

// `puppetserver ca` asks GET /status/v1/simple/ca, with no client certificate,
// whether a server is using the CA directory before it edits it, and refuses
// only when the body is exactly "running".
var _ = Describe("Simple status endpoints", func() {
	var (
		ctx   context.Context
		myCA  *ca.CA
		authd http.Handler // mTLS authorisation on
		plain http.Handler // no AuthConfig
	)

	BeforeEach(func() {
		ctx = context.Background()
		store := storage.New(GinkgoT().TempDir())
		myCA = ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
		myCA.LeafKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
		Expect(store.EnsureDirs(ctx)).To(Succeed())
		Expect(store.SaveCAKey(ctx, cachedKeyPEM)).To(Succeed())
		Expect(store.SaveCACert(ctx, cachedCrtPEM)).To(Succeed())
		Expect(store.UpdateCRL(ctx, cachedCrlPEM)).To(Succeed())
		Expect(store.WriteSerial(ctx, "0001")).To(Succeed())
		Expect(store.TouchInventory(ctx)).To(Succeed())
		Expect(myCA.Init(ctx)).To(Succeed())

		plain = api.New(myCA).Routes()
		srv := api.New(myCA)
		srv.AuthConfig = api.NewAuthConfig(myCA.CACert, map[string]bool{"puppet-server": true})
		authd = srv.Routes()
	})

	serve := func(h http.Handler, method, path string, cert *x509.Certificate) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.TLS = &tls.ConnectionState{}
		if cert != nil {
			req = withClientCert(req, cert)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	expectRunning := func(rec *httptest.ResponseRecorder) {
		GinkgoHelper()
		Expect(rec.Code).To(Equal(http.StatusOK))
		Expect(rec.Body.String()).To(Equal("running"))
		Expect(rec.Header().Get("Content-Type")).To(Equal("text/plain; charset=utf-8"))
	}

	DescribeTable("answering",
		func(path string) {
			By("without a client certificate")
			expectRunning(serve(authd, http.MethodGet, path, nil))
			By("with a non-admin certificate")
			expectRunning(serve(authd, http.MethodGet, path, caIssuedClientCert(ctx, myCA)))
			By("with a revoked certificate")
			expectRunning(serve(authd, http.MethodGet, path, revokedClientCert(ctx, myCA)))
			By("without TLS authorisation configured")
			expectRunning(serve(plain, http.MethodGet, path, nil))
		},
		Entry("the CA service, which puppetserver ca asks", "/status/v1/simple/ca"),
		Entry("the summary", "/status/v1/simple"),
	)

	DescribeTable("says running while vx-cadno is not ready",
		func(path string) {
			store := storage.New(GinkgoT().TempDir())
			held := ca.New(store, ca.AutosignConfig{Mode: "off"}, "puppet.test")
			Expect(testutil.SeedSingleTierCA(ctx, store, "puppet.test")).To(Succeed())
			Expect(held.Init(ctx)).To(Succeed())
			Expect(held.HoldReadinessForUpstreamChain(ctx)).To(BeTrue(), "precondition")
			uninitialised := ca.New(storage.New(GinkgoT().TempDir()), ca.AutosignConfig{Mode: "off"}, "puppet.test")

			for _, c := range []*ca.CA{held, uninitialised} {
				srv := api.New(c)
				srv.AuthConfig = api.NewAuthConfig(myCA.CACert, nil)
				h := srv.Routes()
				Expect(serve(h, http.MethodGet, "/healthz/ready", nil).Code).To(Equal(http.StatusServiceUnavailable))
				expectRunning(serve(h, http.MethodGet, path, nil))
			}
		},
		Entry("the CA service", "/status/v1/simple/ca"),
		Entry("the summary", "/status/v1/simple"),
	)

	DescribeTable("rejects other methods",
		func(method string) {
			for _, path := range []string{"/status/v1/simple", "/status/v1/simple/ca"} {
				Expect(serve(plain, method, path, nil).Code).To(Equal(http.StatusMethodNotAllowed), path)
				Expect(serve(authd, method, path, nil).Code).To(Equal(http.StatusForbidden), path)
			}
		},
		Entry("POST", http.MethodPost),
		Entry("PUT", http.MethodPut),
		Entry("DELETE", http.MethodDelete),
		Entry("PATCH", http.MethodPatch),
	)

	// OpenVox Server's auth.conf rule matches GET alone.
	It("does not admit HEAD without a certificate", func() {
		Expect(serve(authd, http.MethodHead, "/status/v1/simple/ca", nil).Code).To(Equal(http.StatusForbidden))
	})

	// Nothing but the two paths is served or made public. In particular
	// /status/v1/services, where puppetserver ca reads a server version.
	DescribeTable("serves nothing else under /status",
		func(path string) {
			Expect(serve(authd, http.MethodGet, path, nil).Code).To(Equal(http.StatusForbidden))
			rec := serve(plain, http.MethodGet, path, nil)
			Expect(rec.Code).To(Equal(http.StatusNotFound))
			Expect(rec.Body.String()).NotTo(ContainSubstring("running"))
		},
		Entry("the service list", "/status/v1/services"),
		Entry("the CA service's details", "/status/v1/services/ca"),
		Entry("an unknown service", "/status/v1/simple/no-such-service"),
		Entry("a service OpenVox Server has and vx-cadno does not report", "/status/v1/simple/server"),
		Entry("a trailing slash", "/status/v1/simple/ca/"),
		Entry("the CA API prefix", "/puppet-ca/v1/status/v1/simple/ca"),
	)
})
