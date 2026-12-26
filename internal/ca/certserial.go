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
	"bytes"
	"crypto/x509"
	encoding_asn1 "encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

// SerialFromPEM returns the serial number of the certificate certPEM holds, or
// nil when it holds none.
//
// It reads the serial straight from the DER, because crypto/x509 refuses to
// parse some certificates that OpenVox Server signs, such as one whose SAN
// holds an IPv4-mapped IPv6 address. Those are still certificates, and the
// serial is what says whether one is revoked.
//
// It validates nothing beyond the shape of the fields it passes, so a serial
// from here says which certificate this is and never that it is acceptable.
func SerialFromPEM(certPEM []byte) *big.Int {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil
	}
	input := cryptobyte.String(block.Bytes)
	var cert, tbs cryptobyte.String
	serial := new(big.Int)
	if !input.ReadASN1(&cert, asn1.SEQUENCE) ||
		!cert.ReadASN1(&tbs, asn1.SEQUENCE) ||
		!tbs.SkipOptionalASN1(asn1.Tag(0).Constructed().ContextSpecific()) || // version
		!tbs.ReadASN1Integer(serial) ||
		// The signature algorithm, issuer and validity. A CSR and a CRL also
		// open with an INTEGER, their version, and differ from a certificate
		// in what follows it.
		!tbs.SkipASN1(asn1.SEQUENCE) ||
		!tbs.SkipASN1(asn1.SEQUENCE) ||
		!tbs.SkipASN1(asn1.SEQUENCE) {
		return nil
	}
	return serial
}

// rawSignatureAlgorithms are the algorithms verifyRawCert accepts, by OID. SHA-1
// is absent because CheckSignature, unlike CheckSignatureFrom, accepts it.
var rawSignatureAlgorithms = map[string]x509.SignatureAlgorithm{
	"1.2.840.113549.1.1.11": x509.SHA256WithRSA,
	"1.2.840.113549.1.1.12": x509.SHA384WithRSA,
	"1.2.840.113549.1.1.13": x509.SHA512WithRSA,
	"1.2.840.10045.4.3.2":   x509.ECDSAWithSHA256,
	"1.2.840.10045.4.3.3":   x509.ECDSAWithSHA384,
	"1.2.840.10045.4.3.4":   x509.ECDSAWithSHA512,
}

// rawCert is what verifyRawCert reads from a certificate.
type rawCert struct {
	serial              *big.Int
	notBefore, notAfter time.Time
}

// verifyRawCert reads a certificate that crypto/x509 refuses to parse, and
// returns an error unless issuer signed it. That is what makes the serial safe
// to act on: it is the one issuer signed, and not what a damaged file happens
// to hold.
//
// crypto/x509 does the cryptography, over the bytes as they are stored. Nothing
// here says why crypto/x509 refused the certificate, so it must not be trusted
// for anything beyond being revoked.
func verifyRawCert(certPEM []byte, issuer *x509.Certificate) (*rawCert, error) {
	errMalformed := errors.New("malformed certificate")

	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, errors.New("not PEM")
	}
	input := cryptobyte.String(block.Bytes)
	var cert, signed, sigAlg cryptobyte.String
	var signature []byte
	if !input.ReadASN1(&cert, asn1.SEQUENCE) || !input.Empty() ||
		!cert.ReadASN1Element(&signed, asn1.SEQUENCE) ||
		!cert.ReadASN1Element(&sigAlg, asn1.SEQUENCE) ||
		!cert.ReadASN1BitStringAsBytes(&signature) || !cert.Empty() {
		return nil, errMalformed
	}

	raw := &rawCert{serial: new(big.Int)}
	outer := signed
	var tbs, tbsSigAlg, validity cryptobyte.String
	if !outer.ReadASN1(&tbs, asn1.SEQUENCE) ||
		!tbs.SkipOptionalASN1(asn1.Tag(0).Constructed().ContextSpecific()) || // version
		!tbs.ReadASN1Integer(raw.serial) ||
		!tbs.ReadASN1Element(&tbsSigAlg, asn1.SEQUENCE) ||
		!tbs.SkipASN1(asn1.SEQUENCE) || // issuer
		!tbs.ReadASN1(&validity, asn1.SEQUENCE) ||
		!readASN1Time(&validity, &raw.notBefore) ||
		!readASN1Time(&validity, &raw.notAfter) {
		return nil, errMalformed
	}

	// The outer copy is not signed, so it has to match the one that is.
	if !bytes.Equal(sigAlg, tbsSigAlg) {
		return nil, errors.New("the two signature algorithms in the certificate differ")
	}
	var algID cryptobyte.String
	var oid encoding_asn1.ObjectIdentifier
	if !sigAlg.ReadASN1(&algID, asn1.SEQUENCE) || !algID.ReadASN1ObjectIdentifier(&oid) {
		return nil, errMalformed
	}
	algorithm, ok := rawSignatureAlgorithms[oid.String()]
	if !ok {
		return nil, fmt.Errorf("unsupported signature algorithm %s", oid)
	}
	if err := issuer.CheckSignature(algorithm, signed, signature); err != nil {
		return nil, err
	}
	return raw, nil
}

// readASN1Time reads a certificate's validity date, which RFC 5280 writes as a
// UTCTime up to 2049 and as a GeneralizedTime after that.
func readASN1Time(s *cryptobyte.String, out *time.Time) bool {
	if s.PeekASN1Tag(asn1.UTCTime) {
		return s.ReadASN1UTCTime(out)
	}
	return s.ReadASN1GeneralizedTime(out)
}
