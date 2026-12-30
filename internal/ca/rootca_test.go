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
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"os"
	"regexp"
	"strconv"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func rootSpecKey(cfg KeyConfig) crypto.Signer {
	GinkgoHelper()
	key, err := generateKey(cfg)
	Expect(err).NotTo(HaveOccurred())
	return key
}

// rootSpecCert signs a CA certificate for pub. A nil parent self-signs, and
// signer must then be the private half of pub. edit adjusts the template.
func rootSpecCert(cn string, pub crypto.PublicKey, parent *x509.Certificate, signer crypto.Signer,
	edit ...func(*x509.Certificate),
) *x509.Certificate {
	GinkgoHelper()
	ski, err := subjectKeyIDFromPublicKey(pub)
	Expect(err).NotTo(HaveOccurred())
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          ski,
	}
	for _, fn := range edit {
		fn(template)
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

func rootSpecCRL(cert *x509.Certificate, key crypto.Signer, number int64,
	entries ...x509.RevocationListEntry,
) *x509.RevocationList {
	GinkgoHelper()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(number),
		ThisUpdate:                time.Now().Add(-48 * time.Hour),
		NextUpdate:                time.Now().Add(-24 * time.Hour),
		RevokedCertificateEntries: entries,
	}, cert, key)
	Expect(err).NotTo(HaveOccurred())
	crl, err := x509.ParseRevocationList(der)
	Expect(err).NotTo(HaveOccurred())
	return crl
}

var _ = Describe("root CRL refresh margin", func() {
	// The mixin warns once less than upstreamCRLExpiryWarningFraction of an
	// upstream CRL's lifetime remains, the root CRL's included, so a re-issue
	// any later than that alerts in every cycle of a healthy deployment.
	It("re-issues the root CRL before the shipped mixin would warn about it", func() {
		config, err := os.ReadFile("../../mixin/config.libsonnet")
		Expect(err).NotTo(HaveOccurred())
		match := regexp.MustCompile(`(?m)^\s*upstreamCRLExpiryWarningFraction: ([0-9.]+),`).FindSubmatch(config)
		Expect(match).NotTo(BeNil())
		fraction, err := strconv.ParseFloat(string(match[1]), 64)
		Expect(err).NotTo(HaveOccurred())

		Expect(RootCRLRefreshBefore).To(BeNumerically(">", time.Duration(fraction*float64(RootCRLValidity))))
	})
})

var _ = Describe("root subject name", func() {
	It("is a random Puppet Root CA name carrying the configured organisation attributes", func() {
		name, err := rootSubjectName(CASubjectConfig{
			Org: "Org", OrgUnit: "Unit", Country: "GB", Locality: "Town", Province: "Shire",
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(name.CommonName).To(MatchRegexp(`^Puppet Root CA: [0-9a-f]{14}$`))
		Expect(name.Organization).To(Equal([]string{"Org"}))
		Expect(name.OrganizationalUnit).To(Equal([]string{"Unit"}))
		Expect(name.Country).To(Equal([]string{"GB"}))
		Expect(name.Locality).To(Equal([]string{"Town"}))
		Expect(name.Province).To(Equal([]string{"Shire"}))
	})

	It("differs between calls", func() {
		first, err := rootSubjectName(CASubjectConfig{})
		Expect(err).NotTo(HaveOccurred())
		second, err := rootSubjectName(CASubjectConfig{})
		Expect(err).NotTo(HaveOccurred())
		Expect(first.CommonName).NotTo(Equal(second.CommonName))
	})
})

var _ = Describe("root certificate", func() {
	It("is a self-signed CA with no path length constraint", func() {
		key := rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
		now := time.Now().UTC().Truncate(time.Second)
		subject := pkix.Name{CommonName: "Puppet Root CA: 0123456789abcd"}

		cert, err := newRootCertificate(key, subject, 48*time.Hour, now)
		Expect(err).NotTo(HaveOccurred())

		Expect(cert.CheckSignatureFrom(cert)).To(Succeed())
		Expect(cert.Subject.CommonName).To(Equal(subject.CommonName))
		Expect(cert.RawIssuer).To(Equal(cert.RawSubject))
		Expect(publicKeysEqual(cert.PublicKey, key.Public())).To(BeTrue())
		Expect(cert.IsCA).To(BeTrue())
		Expect(cert.KeyUsage).To(Equal(x509.KeyUsageCertSign | x509.KeyUsageCRLSign))
		// A parsed certificate without pathLenConstraint reports -1.
		Expect(cert.MaxPathLen).To(Equal(-1))
		Expect(cert.MaxPathLenZero).To(BeFalse())
		ski, err := subjectKeyIDFromPublicKey(key.Public())
		Expect(err).NotTo(HaveOccurred())
		Expect(cert.SubjectKeyId).To(Equal(ski))
		Expect(cert.NotBefore).To(Equal(now.Add(-24 * time.Hour)))
		Expect(cert.NotAfter).To(Equal(now.Add(48 * time.Hour)))
	})
})

var _ = Describe("root certificate selection for a stored root key", func() {
	type selection struct {
		bundle []*x509.Certificate
		pub    crypto.PublicKey
		want   *x509.Certificate
	}

	// chain builds CA certificate then root, the root adjusted by edit.
	chain := func(edit ...func(*x509.Certificate)) (selection, crypto.Signer) {
		rootKey := rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
		caKey := rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
		root := rootSpecCert("root", rootKey.Public(), nil, rootKey, edit...)
		ca := rootSpecCert("ca", caKey.Public(), root, rootKey)
		return selection{bundle: []*x509.Certificate{ca, root}, pub: rootKey.Public(), want: root}, caKey
	}

	DescribeTable("returns the self-signed certificate the key belongs to",
		func(build func() selection) {
			s := build()
			got, err := rootCertFor(s.bundle, s.pub)
			Expect(err).NotTo(HaveOccurred())
			Expect(got).To(BeIdenticalTo(s.want))
		},
		Entry("in a two-certificate bundle", func() selection {
			s, _ := chain()
			return s
		}),
		Entry("in a four-certificate bundle, as its last certificate", func() selection {
			rootKey := rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
			upperKey := rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
			lowerKey := rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
			caKey := rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
			root := rootSpecCert("root", rootKey.Public(), nil, rootKey)
			upper := rootSpecCert("upper", upperKey.Public(), root, rootKey)
			lower := rootSpecCert("lower", lowerKey.Public(), upper, upperKey)
			ca := rootSpecCert("ca", caKey.Public(), lower, lowerKey)
			return selection{bundle: []*x509.Certificate{ca, lower, upper, root}, pub: rootKey.Public(), want: root}
		}),
		Entry("in the middle of the bundle, before another root", func() selection {
			s, _ := chain()
			otherKey := rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
			s.bundle = append(s.bundle, rootSpecCert("other root", otherKey.Public(), nil, otherKey))
			return s
		}),
		Entry("when the root has no key usage extension", func() selection {
			s, _ := chain(func(t *x509.Certificate) { t.KeyUsage = 0 })
			return s
		}),
	)

	DescribeTable("refuses, saying why",
		func(build func() selection, why string) {
			s := build()
			got, err := rootCertFor(s.bundle, s.pub)
			Expect(err).To(MatchError(ErrNoUsableRootKey))
			Expect(err).To(MatchError(ContainSubstring(why)))
			Expect(got).To(BeNil())
		},
		Entry("a key matching no certificate", func() selection {
			s, _ := chain()
			s.pub = rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA}).Public()
			return s
		}, "no self-signed certificate"),
		Entry("a key matching only the CA certificate", func() selection {
			s, caKey := chain()
			s.pub = caKey.Public()
			return s
		}, "no self-signed certificate"),
		Entry("a key matching only a self-signed CA certificate", func() selection {
			key := rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
			return selection{bundle: []*x509.Certificate{rootSpecCert("ca", key.Public(), nil, key)}, pub: key.Public()}
		}, "no self-signed certificate"),
		Entry("a key matching only an intermediate that is not self-signed", func() selection {
			s, _ := chain()
			midKey := rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
			rootKey := rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
			root := rootSpecCert("root", rootKey.Public(), nil, rootKey)
			mid := rootSpecCert("mid", midKey.Public(), root, rootKey)
			return selection{bundle: []*x509.Certificate{s.bundle[0], mid, root}, pub: midKey.Public()}
		}, "no self-signed certificate"),
		// Its subject equals its issuer, so only the signature tells it from a
		// self-signed certificate.
		Entry("a certificate another key of the same name signed", func() selection {
			s, _ := chain()
			key := rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
			otherKey := rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
			other := rootSpecCert("root", otherKey.Public(), nil, otherKey)
			cert := rootSpecCert("root", key.Public(), other, otherKey)
			return selection{bundle: []*x509.Certificate{s.bundle[0], cert, other}, pub: key.Public()}
		}, "no self-signed certificate"),
		Entry("an empty bundle", func() selection {
			return selection{pub: rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA}).Public()}
		}, "no self-signed certificate"),
		Entry("a root whose key usage lacks cRLSign", func() selection {
			s, _ := chain(func(t *x509.Certificate) { t.KeyUsage = x509.KeyUsageCertSign })
			return s
		}, "cRLSign"),
		Entry("a root with no subject key identifier", func() selection {
			key := rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
			caKey := rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
			// CreateCertificate generates an identifier for any CA template, so
			// drop it from the parsed form to stand in for a root without one.
			root := rootSpecCert("root", key.Public(), nil, key)
			root.SubjectKeyId = nil
			ca := rootSpecCert("ca", caKey.Public(), root, key)
			return selection{bundle: []*x509.Certificate{ca, root}, pub: key.Public()}
		}, "subject key identifier"),
		Entry("a self-signed certificate that is not a CA", func() selection {
			s, _ := chain(func(t *x509.Certificate) { t.IsCA = false })
			return s
		}, "not a CA certificate"),
		Entry("a self-signed certificate with no basic constraints", func() selection {
			s, _ := chain(func(t *x509.Certificate) { t.BasicConstraintsValid = false })
			return s
		}, "not a CA certificate"),
	)
})

var _ = Describe("root CRL re-issue", func() {
	var (
		rootKey crypto.Signer
		root    *x509.Certificate
		now     time.Time
	)

	BeforeEach(func() {
		rootKey = rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
		root = rootSpecCert("root", rootKey.Public(), nil, rootKey)
		now = time.Now().UTC().Truncate(time.Second)
	})

	It("advances the number and the validity of an expired CRL", func() {
		current := rootSpecCRL(root, rootKey, 7)

		next, err := ReissueRootCRL(root, rootKey, current, now)
		Expect(err).NotTo(HaveOccurred())

		Expect(next.Number).To(Equal(big.NewInt(8)))
		Expect(current.Number).To(Equal(big.NewInt(7)))
		Expect(next.ThisUpdate).To(Equal(now))
		Expect(next.NextUpdate).To(Equal(now.Add(RootCRLValidity)))
		Expect(next.CheckSignatureFrom(root)).To(Succeed())
		Expect(next.AuthorityKeyId).To(Equal(root.SubjectKeyId))
		Expect(next.RevokedCertificateEntries).To(BeEmpty())
	})

	It("carries every revoked entry unchanged", func() {
		invalidityDate, err := asn1.MarshalWithParams(now.Add(-72*time.Hour), "generalized")
		Expect(err).NotTo(HaveOccurred())
		current := rootSpecCRL(root, rootKey, 1,
			x509.RevocationListEntry{SerialNumber: big.NewInt(11), RevocationTime: now.Add(-48 * time.Hour), ReasonCode: 1},
			x509.RevocationListEntry{
				SerialNumber:    big.NewInt(12),
				RevocationTime:  now.Add(-24 * time.Hour),
				ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 24}, Value: invalidityDate}},
			},
		)

		next, err := ReissueRootCRL(root, rootKey, current, now)
		Expect(err).NotTo(HaveOccurred())

		// Raw is the DER of the whole entry: serial, date and every extension.
		Expect(next.RevokedCertificateEntries).To(HaveLen(2))
		for i, entry := range next.RevokedCertificateEntries {
			Expect(entry.Raw).To(Equal(current.RevokedCertificateEntries[i].Raw))
		}
		Expect(next.RevokedCertificateEntries[0].ReasonCode).To(Equal(1))
	})

	// numberlessRootCRL is a CRL of root's as another tool may write one, with no
	// number and with entry extensions CreateRevocationList refuses.
	numberlessRootCRL := func(entries ...pkix.RevokedCertificate) *x509.RevocationList {
		GinkgoHelper()
		//nolint:staticcheck // SA1019: deprecated for writing just the CRL these specs need
		der, err := root.CreateCRL(rand.Reader, rootKey, entries, now.Add(-time.Hour), now.Add(time.Hour))
		Expect(err).NotTo(HaveOccurred())
		crl, err := x509.ParseRevocationList(der)
		Expect(err).NotTo(HaveOccurred())
		return crl
	}

	// RFC 5280 5.3.1 prefers the extension absent to a reason of unspecified.
	It("drops a reason code of unspecified and keeps the entry", func() {
		reasonCode := asn1.ObjectIdentifier{2, 5, 29, 21}
		current := numberlessRootCRL(pkix.RevokedCertificate{
			SerialNumber:   big.NewInt(11),
			RevocationTime: now.Add(-48 * time.Hour),
			Extensions:     []pkix.Extension{{Id: reasonCode, Value: []byte{0x0a, 0x01, 0x00}}},
		})
		Expect(current.RevokedCertificateEntries[0].Extensions).To(ConsistOf(HaveField("Id", Equal(reasonCode))))

		next, err := ReissueRootCRL(root, rootKey, current, now)
		Expect(err).NotTo(HaveOccurred())

		Expect(next.RevokedCertificateEntries).To(HaveLen(1))
		Expect(next.RevokedCertificateEntries[0].SerialNumber).To(Equal(big.NewInt(11)))
		Expect(next.RevokedCertificateEntries[0].RevocationTime).To(Equal(now.Add(-48 * time.Hour)))
		Expect(next.RevokedCertificateEntries[0].Extensions).To(BeEmpty())
	})

	It("starts the sequence at 1 from a CRL that carries no number", func() {
		current := numberlessRootCRL()
		Expect(current.Number).To(BeNil(), "the fixture must carry no number")

		next, err := ReissueRootCRL(root, rootKey, current, now)
		Expect(err).NotTo(HaveOccurred())

		Expect(next.Number).To(Equal(big.NewInt(1)))
		Expect(next.CheckSignatureFrom(root)).To(Succeed())
	})

	It("works with an RSA root key above an ECDSA CA key", func() {
		rsaKey := rootSpecKey(KeyConfig{Algo: KeyAlgoRSA, Size: 2048})
		caKey := rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
		rsaRoot := rootSpecCert("rsa root", rsaKey.Public(), nil, rsaKey)
		ca := rootSpecCert("ecdsa ca", caKey.Public(), rsaRoot, rsaKey)

		found, err := rootCertFor([]*x509.Certificate{ca, rsaRoot}, rsaKey.Public())
		Expect(err).NotTo(HaveOccurred())
		next, err := ReissueRootCRL(found, rsaKey, rootSpecCRL(rsaRoot, rsaKey, 1), now)
		Expect(err).NotTo(HaveOccurred())

		Expect(next.CheckSignatureFrom(rsaRoot)).To(Succeed())
		roots := x509.NewCertPool()
		roots.AddCert(rsaRoot)
		_, err = ca.Verify(x509.VerifyOptions{Roots: roots})
		Expect(err).NotTo(HaveOccurred())
	})

	// Absent key usage restricts nothing (RFC 5280 4.2.1.3), and rootCertFor
	// accepts such a root, so the re-issue has to work for it too.
	It("re-issues for a root that has no key usage extension", func() {
		bare := rootSpecCert("bare root", rootKey.Public(), nil, rootKey,
			func(t *x509.Certificate) { t.KeyUsage = 0 })
		Expect(bare.KeyUsage).To(BeZero())
		// x509 will not sign for bare itself, so the current CRL, as another
		// tool would have written it, is signed through a copy that may.
		signer := *bare
		signer.KeyUsage = x509.KeyUsageCRLSign

		next, err := ReissueRootCRL(bare, rootKey, rootSpecCRL(&signer, rootKey, 3), now)
		Expect(err).NotTo(HaveOccurred())

		Expect(next.CheckSignatureFrom(bare)).To(Succeed())
		Expect(next.Number).To(Equal(big.NewInt(4)))
		Expect(bare.KeyUsage).To(BeZero())
	})

	// Dropping one would widen what the re-issued CRL claims to cover, an
	// issuing distribution point's scope above all.
	It("carries every CRL-level extension across, criticality and all", func() {
		// issuingDistributionPoint with onlyContainsCACerts, and one of no
		// particular meaning that is not critical.
		extensions := []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: []byte{0x30, 0x03, 0x82, 0x01, 0xff}},
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 34380, 99}, Value: []byte{0x05, 0x00}},
		}
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number: big.NewInt(3), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour),
			ExtraExtensions: extensions,
		}, root, rootKey)
		Expect(err).NotTo(HaveOccurred())
		current, err := x509.ParseRevocationList(der)
		Expect(err).NotTo(HaveOccurred())

		next, err := ReissueRootCRL(root, rootKey, current, now)
		Expect(err).NotTo(HaveOccurred())

		// Beside the two Go writes itself, each once.
		Expect(next.Extensions).To(HaveLen(4))
		Expect(next.Extensions).To(ContainElements(extensions[0], extensions[1]))
		Expect(next.Number).To(Equal(big.NewInt(4)))
		Expect(next.AuthorityKeyId).To(Equal(root.SubjectKeyId))
	})

	It("refuses a CRL signed by a different certificate", func() {
		otherKey := rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA})
		other := rootSpecCert("root", otherKey.Public(), nil, otherKey)

		next, err := ReissueRootCRL(root, rootKey, rootSpecCRL(other, otherKey, 1), now)
		Expect(err).To(MatchError(ContainSubstring("not signed by the root certificate")))
		Expect(next).To(BeNil())
	})

	// Two self-signed certificates may share a key, and a re-issued CRL has to
	// replace the one it came from.
	It("refuses a CRL under another name, even one the root key signed", func() {
		other := rootSpecCert("another name", rootKey.Public(), nil, rootKey)

		next, err := ReissueRootCRL(root, rootKey, rootSpecCRL(other, rootKey, 1), now)
		Expect(err).To(MatchError(ContainSubstring("issuer name")))
		Expect(next).To(BeNil())
	})

	It("refuses a key that does not match the root certificate", func() {
		current := rootSpecCRL(root, rootKey, 1)

		next, err := ReissueRootCRL(root, rootSpecKey(KeyConfig{Algo: KeyAlgoECDSA}), current, now)
		Expect(err).To(MatchError(ContainSubstring("does not match the root certificate")))
		Expect(next).To(BeNil())
	})

	It("refuses to create a CRL from nothing", func() {
		next, err := ReissueRootCRL(root, rootKey, nil, now)
		Expect(err).To(MatchError(ContainSubstring("no current root CRL")))
		Expect(next).To(BeNil())
	})
})
