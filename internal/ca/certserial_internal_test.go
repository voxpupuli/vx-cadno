// Copyright (C) 2026 Chris Boot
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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

// verifyRawCert decides whether a certificate crypto/x509 refuses may have its
// serial revoked, so each thing it refuses needs a spec.
var _ = Describe("verifyRawCert", func() {
	parse := func(certPEM []byte) *x509.Certificate {
		GinkgoHelper()
		cert := parseCertPEM(certPEM)
		Expect(cert).NotTo(BeNil())
		return cert
	}

	Context("with certificates OpenVox Server signed", func() {
		// Recorded for the API contract suite.
		const cadir = "../api/testdata/contract/cadir"
		var issuer *x509.Certificate

		read := func(name string) []byte {
			GinkgoHelper()
			contents, err := os.ReadFile(filepath.Join(cadir, name))
			Expect(err).NotTo(HaveOccurred())
			return contents
		}

		BeforeEach(func() { issuer = parse(read("ca_crt.pem")) })

		It("accepts one crypto/x509 refuses", func() {
			certPEM := read("signed/corner-mapped.pem")
			Expect(parseCertPEM(certPEM)).To(BeNil(), "precondition")

			raw, err := verifyRawCert(certPEM, issuer)
			Expect(err).NotTo(HaveOccurred())
			Expect(raw.serial).To(Equal(SerialFromPEM(certPEM)))
			Expect(raw.notAfter).To(BeTemporally(">", raw.notBefore))
		})

		It("reads the others as crypto/x509 does", func() {
			names, err := filepath.Glob(filepath.Join(cadir, "signed", "*.pem"))
			Expect(err).NotTo(HaveOccurred())
			compared := 0
			for _, name := range names {
				certPEM, err := os.ReadFile(name)
				Expect(err).NotTo(HaveOccurred())
				cert := parseCertPEM(certPEM)
				if cert == nil {
					continue
				}
				compared++
				raw, err := verifyRawCert(certPEM, issuer)
				Expect(err).NotTo(HaveOccurred(), name)
				Expect(raw.serial).To(Equal(cert.SerialNumber), name)
				Expect(raw.notBefore).To(BeTemporally("==", cert.NotBefore), name)
				Expect(raw.notAfter).To(BeTemporally("==", cert.NotAfter), name)
			}
			Expect(compared).To(BeNumerically(">", 5))
		})

		It("refuses it with any one bit changed", func() {
			block, _ := pem.Decode(read("signed/corner-mapped.pem"))
			Expect(block).NotTo(BeNil())
			for i := range block.Bytes {
				for bit := range 8 {
					block.Bytes[i] ^= 1 << bit
					_, err := verifyRawCert(pem.EncodeToMemory(block), issuer)
					block.Bytes[i] ^= 1 << bit
					if err == nil {
						Fail("accepted with a bit changed in byte " + big.NewInt(int64(i)).String())
					}
				}
			}
		})

		It("refuses it with anything appended", func() {
			block, _ := pem.Decode(read("signed/corner-mapped.pem"))
			Expect(block).NotTo(BeNil())
			block.Bytes = append(block.Bytes, 0)
			_, err := verifyRawCert(pem.EncodeToMemory(block), issuer)
			Expect(err).To(MatchError("malformed certificate"))
		})
	})

	It("refuses a file that is not PEM", func() {
		_, err := verifyRawCert([]byte("not a certificate"), &x509.Certificate{})
		Expect(err).To(MatchError("not PEM"))
	})

	Context("with each signature algorithm", func() {
		// ecdsaCA returns a CA certificate and key on curve, in PEM.
		ecdsaCA := func(curve elliptic.Curve) (certPEM, keyPEM []byte) {
			GinkgoHelper()
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			Expect(err).NotTo(HaveOccurred())
			template := &x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Puppet CA"},
				NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
			Expect(err).NotTo(HaveOccurred())
			keyDER, err := x509.MarshalPKCS8PrivateKey(key)
			Expect(err).NotTo(HaveOccurred())
			return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
				pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		}
		rsaCA := func() (certPEM, keyPEM []byte) {
			GinkgoHelper()
			keyPEM, certPEM, _, err := testutil.GenerateTestCA()
			Expect(err).NotTo(HaveOccurred())
			return certPEM, keyPEM
		}
		p384 := func() (certPEM, keyPEM []byte) { return ecdsaCA(elliptic.P384()) }

		verify := func(newCA func() (certPEM, keyPEM []byte), algorithm x509.SignatureAlgorithm) (*rawCert, error) {
			GinkgoHelper()
			caPEM, keyPEM := newCA()
			certPEM, err := testutil.UnparseableCert("mapped-node", big.NewInt(0xABC123), caPEM, keyPEM,
				func(c *x509.Certificate) { c.SignatureAlgorithm = algorithm })
			Expect(err).NotTo(HaveOccurred())
			return verifyRawCert(certPEM, parse(caPEM))
		}

		DescribeTable("accepts it",
			func(newCA func() (certPEM, keyPEM []byte), algorithm x509.SignatureAlgorithm) {
				raw, err := verify(newCA, algorithm)
				Expect(err).NotTo(HaveOccurred())
				Expect(raw.serial).To(Equal(big.NewInt(0xABC123)))
			},
			Entry("RSA with SHA-256", rsaCA, x509.SHA256WithRSA),
			Entry("RSA with SHA-384", rsaCA, x509.SHA384WithRSA),
			Entry("RSA with SHA-512", rsaCA, x509.SHA512WithRSA),
			Entry("ECDSA with SHA-256", p384, x509.ECDSAWithSHA256),
			Entry("ECDSA with SHA-384", p384, x509.ECDSAWithSHA384),
			Entry("ECDSA with SHA-512", p384, x509.ECDSAWithSHA512),
		)

		DescribeTable("refuses it",
			func(newCA func() (certPEM, keyPEM []byte), algorithm x509.SignatureAlgorithm, oid string) {
				_, err := verify(newCA, algorithm)
				Expect(err).To(MatchError("unsupported signature algorithm " + oid))
			},
			Entry("RSA-PSS", rsaCA, x509.SHA256WithRSAPSS, "1.2.840.113549.1.1.10"),
			// CheckSignature would accept these two.
			Entry("RSA with SHA-1", rsaCA, x509.SHA1WithRSA, "1.2.840.113549.1.1.5"),
			Entry("ECDSA with SHA-1", p384, x509.ECDSAWithSHA1, "1.2.840.10045.4.1"),
		)
	})
})
