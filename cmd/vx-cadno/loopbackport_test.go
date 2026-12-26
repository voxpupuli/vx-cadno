// Copyright (C) 2026 Chris Boot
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
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// The ports freeLoopbackPort chooses from. A kernel gives ports from 32768
// (Linux) or 49152 (macOS) upwards, by default, to every outgoing connection
// and to every listener that asks for port 0. These are below both.
const (
	firstSpecPort = 20000
	specPortCount = 10000
)

// Each test process starts somewhere else in the range, so that two running at
// once are unlikely to choose the same port.
var (
	specPortStart  = rand.IntN(specPortCount)
	specPortsTried atomic.Int64
)

// freeLoopbackPort returns a loopback port nothing was listening on a moment
// ago, and never the same one twice in a test process. The serve command takes
// its port from configuration and reports it back only as written, so a spec
// has to choose one, and nothing holds it until the server binds it. Another
// process can take it in between only by asking for that port by number: see
// firstSpecPort.
func freeLoopbackPort() int {
	GinkgoHelper()
	for {
		tried := int(specPortsTried.Add(1)) - 1
		Expect(tried).To(BeNumerically("<", specPortCount), "every port in the range has been used")
		port := firstSpecPort + (specPortStart+tried)%specPortCount
		l, err := net.Listen("tcp", loopbackAddr(port))
		if errors.Is(err, syscall.EADDRINUSE) {
			continue
		}
		Expect(err).NotTo(HaveOccurred())
		Expect(l.Close()).To(Succeed())
		return port
	}
}

func loopbackAddr(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

// scrapeMetrics fetches /metrics from addr. A server whose metrics port is
// taken logs that and carries on without the exporter, so whatever has the port
// answers here instead: anything but a 200 fails naming the address.
//
// It asserts through g, so that Eventually retries a refused connection: the
// exporter binds in a goroutine of its own, unordered against READY=1.
func scrapeMetrics(g Gomega, addr string) string {
	GinkgoHelper()
	resp, err := plainClient().Get("http://" + addr + "/metrics")
	g.Expect(err).NotTo(HaveOccurred())
	defer resp.Body.Close()
	g.Expect(resp.StatusCode).To(Equal(http.StatusOK),
		"%s does not serve /metrics: something else may have taken the port", addr)
	body, err := io.ReadAll(resp.Body)
	g.Expect(err).NotTo(HaveOccurred())
	return string(body)
}

// frontendLive reports why the frontend on port is not up yet, or nil once it
// is. It asks for the liveness probe rather than only connecting, which would
// also succeed against something else that had taken the port.
func frontendLive(port int) error {
	url := "http://" + loopbackAddr(port) + "/healthz/live"
	resp, err := plainClient().Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered HTTP %d: something else may have taken the port", url, resp.StatusCode)
	}
	return nil
}

var _ = Describe("the port a spec chooses for a server", func() {
	It("is never the same one twice", func() {
		seen := map[int]bool{}
		for range 1000 {
			port := freeLoopbackPort()
			Expect(seen).NotTo(HaveKey(port))
			seen[port] = true
		}
	})

	It("is not one the kernel gives out by itself", func() {
		Expect(freeLoopbackPort()).To(BeNumerically("<", 32768))
	})

	It("is not one something is listening on", func() {
		next := freeLoopbackPort() + 1
		// If this fails, something else is listening on it, which does as well.
		if l, err := net.Listen("tcp", loopbackAddr(next)); err == nil {
			DeferCleanup(l.Close)
		}
		Expect(freeLoopbackPort()).NotTo(Equal(next))
	})
})

var _ = Describe("a port something else has taken", func() {
	var other string

	BeforeEach(func() {
		srv := httptest.NewServer(http.NotFoundHandler())
		DeferCleanup(srv.Close)
		other = strings.TrimPrefix(srv.URL, "http://")
	})

	It("is named when it was meant for metrics", func() {
		err := InterceptGomegaFailure(func() { scrapeMetrics(Default, other) })
		Expect(err).To(MatchError(ContainSubstring(other + " does not serve /metrics")))
	})

	It("is not mistaken for the frontend", func() {
		_, port, err := net.SplitHostPort(other)
		Expect(err).NotTo(HaveOccurred())
		n, err := strconv.Atoi(port)
		Expect(err).NotTo(HaveOccurred())
		Expect(frontendLive(n)).To(MatchError(ContainSubstring(other + "/healthz/live answered HTTP 404")))
	})
})
