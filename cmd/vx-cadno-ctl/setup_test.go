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
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/pkcs8enc"
	"github.com/voxpupuli/vx-cadno/internal/storage"
)

// caOnDisk returns the CA certificate the cadir actually holds, and the raw
// PEM it was read from.
//
// Deliberately a second, independent route to the subject: the specs below
// compare setup's output against this, and if the expected value were
// assembled from --hostname the same way the code under test assembles it, no
// assertion over the pair could fail whatever setup printed.
func caOnDisk(caDir string) (*x509.Certificate, []byte) {
	GinkgoHelper()
	pemBytes, err := os.ReadFile(filepath.Join(caDir, "ca_crt.pem"))
	Expect(err).NotTo(HaveOccurred(), "reading the CA certificate")
	block, _ := pem.Decode(pemBytes)
	Expect(block).NotTo(BeNil(), "the CA certificate must be PEM")
	cert, err := x509.ParseCertificate(block.Bytes)
	Expect(err).NotTo(HaveOccurred(), "parsing the CA certificate")
	return cert, pemBytes
}

// seedExistingCA bootstraps a real CA into caDir under a subject of its own,
// unrelated to any --hostname a spec then passes to setup.
//
// ECDSA P-256 rather than the shipped RSA 4096 default: this fixture exists
// only to make setup's load path reachable, and the key algorithm has no
// bearing on which subject setup reports. The one spec that must exercise the
// bootstrap path drives setup itself, defaults and all.
func seedExistingCA(caDir, hostname string) {
	GinkgoHelper()
	seeded := ca.New(storage.New(caDir), ca.AutosignConfig{Mode: "off"}, hostname)
	seeded.CAKeyConfig = ca.KeyConfig{Algo: ca.KeyAlgoECDSA, Size: 256}
	Expect(seeded.Init(context.Background())).To(Succeed(), "seeding an existing CA")
}

// `setup` calls CA.Init, which either bootstraps a new CA or loads one that is
// already there, and then reports success. It used to assemble that report out
// of the --hostname flag on both paths, so pointing setup at a cadir that
// already held a CA printed "CA initialized" and a CN that existed nowhere:
// the truthful line ("Loaded existing CA") went to stderr as a log record and
// the false one to stdout, so the ordinary capture kept the wrong one.
//
// Two separate claims were wrong, and these specs pin both: the value, which
// must come off the certificate rather than the flag, and the verb, which must
// not assert an initialisation that did not happen.
var _ = Describe("setup subcommand output", func() {
	var cfg string

	BeforeEach(func() {
		saveCtlGlobals()
		clearCtlEnv()
		// The --config flag is what actually isolates these specs, and it is
		// not interchangeable with clearCtlEnv above. `setup` reaches
		// PersistentPreRunE like every other subcommand, which resolves a
		// config file and fails the command outright if it cannot be parsed;
		// on a machine that really runs vx-cadno that resolves to the host's
		// own /etc/vx-cadno/ctl.yaml. clearCtlEnv does not cover this, because
		// VX_CADNO_CTL_CONFIG is deliberately absent from ctlEnvVars -- that
		// list is the vars applyCtlEnv reads, and the config path is resolved
		// before them. Only an explicit --config outranks both the environment
		// variable and the host file.
		//
		// clearCtlEnv and saveCtlGlobals are here for the reason the sibling
		// spec files have them -- no spec should leave the package globals
		// holding values the next one inherits -- not because they close the
		// hole above.
		cfg = writeTempCtlConfig("")
	})

	// runSetup drives the subcommand through the root, as an operator does.
	runSetup := func(args ...string) string {
		GinkgoHelper()
		out, err := captureStdout(append([]string{"setup", "--config", cfg}, args...))
		Expect(err).NotTo(HaveOccurred(), "setup")
		return out
	}

	It("names the subject of the CA it has just created", func() {
		// The bootstrap path, and the control for the load-path specs below:
		// here the CN genuinely is derived from --hostname, so a fix that
		// simply stopped printing anything useful would fail this.
		caDir := GinkgoT().TempDir()

		out := runSetup("--cadir", caDir, "--hostname", "bootstrapped.example.com")

		cert, _ := caOnDisk(caDir)
		// The "Puppet CA: " prefix is minted into the subject and is Puppet
		// compatibility surface. Asserted here so that reporting the real
		// subject cannot quietly become an opportunity to restyle it.
		Expect(cert.Subject.CommonName).To(Equal("Puppet CA: bootstrapped.example.com"))
		Expect(out).To(ContainSubstring(caDir))

		// strconv.Quote, not the bare CN: both branches print through %q, and
		// AGENTS.md and the CodeQL exclusion both now record that setup's CN
		// line is pinned by a spec. A ContainSubstring of the bare name is
		// satisfied by the unquoted rendering too, so it would have left that
		// claim true of only the load path -- and the CodeQL exclusion would
		// go on suppressing alerts here after a later change dropped the %q.
		Expect(out).To(ContainSubstring(strconv.Quote(cert.Subject.CommonName)),
			"the subject must appear, escaped, on this path too:\n%s", out)

		// The verb, pinned on this path as well as on the load path. Without
		// the pair below the CN and the cadir are all that is asserted, and
		// both appear in the other branch's line too -- so collapsing the two
		// branches into an unconditional "Existing CA certificate found" would
		// satisfy every other assertion in this file.
		Expect(out).To(ContainSubstring("CA certificate and key created"),
			"the bootstrap path must report an initialisation:\n%s", out)
		Expect(out).NotTo(ContainSubstring("Existing CA certificate found"),
			"nothing was found; this CA was just created:\n%s", out)
	})

	Context("against a cadir that already holds a CA", func() {
		const (
			seededHost = "already-here.example.com"
			flagHost   = "totally-different.example.com"
		)

		var (
			caDir  string
			before []byte
			out    string
		)

		BeforeEach(func() {
			caDir = GinkgoT().TempDir()
			seedExistingCA(caDir, seededHost)
			_, before = caOnDisk(caDir)

			out = runSetup("--cadir", caDir, "--hostname", flagHost)
		})

		It("reports the subject it loaded, not the --hostname it was passed", func() {
			cert, _ := caOnDisk(caDir)

			Expect(out).To(ContainSubstring(cert.Subject.CommonName),
				"the CN printed must be the one on the certificate:\n%s", out)
			Expect(out).NotTo(ContainSubstring(flagHost),
				"--hostname has no effect on the load path, so echoing it names a CA that exists nowhere:\n%s", out)
			// Both branches print absDir through the same argument, so covering
			// it on one and not the other leaves a mutation that swaps the path
			// on this branch alone uncaught.
			Expect(out).To(ContainSubstring(caDir),
				"the cadir printed must be the one that was addressed:\n%s", out)
		})

		It("does not claim to have initialised a CA it only loaded", func() {
			Expect(out).NotTo(ContainSubstring("CA certificate and key created"),
				"nothing was initialised:\n%s", out)
			Expect(out).To(ContainSubstring("Existing CA certificate found"),
				"the load path must say what actually happened:\n%s", out)
		})

		It("leaves the existing CA untouched", func() {
			// The other way to make the message true would be to re-bootstrap
			// so the CN matches the flag, which would retire the CA and
			// invalidate every certificate issued under it. Pin the certificate
			// bytes so a fix cannot take that route.
			_, after := caOnDisk(caDir)
			Expect(after).To(Equal(before), "setup must not replace an existing CA")
		})
	})

	It("refuses when it cannot tell whether a CA is already there", func() {
		// The probe's error branch. It decides which of the two success lines
		// is printed, so a failure it swallowed would report the wrong one --
		// and reporting the wrong one is the whole of #353.
		//
		// An unreadable cadir, not a cadir that is a regular file: the
		// instance lock is taken BEFORE this probe and creates a `locks`
		// subdirectory, so a file fails at `creating same-host lock directory`
		// and never reaches HasCACert. That spec would pass on an error raised
		// two statements earlier. An unreadable directory only downgrades the
		// lock to a warning, so it is the fixture that actually lands here.
		caDir := GinkgoT().TempDir()
		Expect(os.Chmod(caDir, 0000)).To(Succeed())
		// Restore before Ginkgo's own cleanup, which cannot remove a 0000 dir.
		DeferCleanup(func() { _ = os.Chmod(caDir, 0o755) })

		if _, err := os.ReadDir(caDir); err == nil {
			Skip("this user can read a 0000 directory (running as root), so the probe cannot be made to fail")
		}

		_, err := captureStdout([]string{"setup", "--config", cfg, "--cadir", caDir, "--hostname", "unused.example.com"})

		Expect(err).To(MatchError(ContainSubstring("checking for an existing CA certificate in")),
			"the probe's failure must be reported as itself, not swallowed into a success line")
		Expect(err).To(MatchError(ContainSubstring(caDir)))

		// Readable again before asserting on the contents: BeAnExistingFile
		// cannot stat inside a 0000 directory, so it reports "permission
		// denied" rather than "absent" and would fail whatever setup did.
		Expect(os.Chmod(caDir, 0o755)).To(Succeed())
		Expect(filepath.Join(caDir, "ca_crt.pem")).NotTo(BeAnExistingFile(),
			"a refused setup must not have bootstrapped a CA")
	})

	It("quotes a subject read off disk so it cannot forge a line", func() {
		// On the load path the printed value comes from a certificate that was
		// found in the cadir rather than from anything this process chose, so
		// AGENTS.md's escaping rule applies to it: an unescaped control
		// character in the subject would let the certificate write its own
		// line of operator-facing output.
		const forged = "evil\nCA certificate and key created in /somewhere-else"
		caDir := GinkgoT().TempDir()
		seedExistingCA(caDir, forged)

		cert, _ := caOnDisk(caDir)
		Expect(cert.Subject.CommonName).To(ContainSubstring("\n"),
			"the fixture must actually carry the control character, or this spec asserts nothing")

		out := runSetup("--cadir", caDir, "--hostname", "unused.example.com")

		Expect(out).To(ContainSubstring(strconv.Quote(cert.Subject.CommonName)),
			"the subject must appear, escaped:\n%s", out)
		Expect(out).NotTo(ContainSubstring("\nCA certificate and key created"),
			"a newline in the subject must not start a line of its own:\n%s", out)
	})
})

// setup reaches the passphrase through Init, whose unreadable-file error is
// shared with the server. It has to name the flag setup was given, not the
// server's setting.
var _ = Describe("setup subcommand passphrase file", func() {
	It("names --ca-key-passphrase-file, and not its value, when the file cannot be read", func() {
		saveCtlGlobals()
		clearCtlEnv()
		cfg := writeTempCtlConfig("")
		GinkgoT().Setenv(ca.DefaultPassphraseEnvVar, "")

		_, err := captureStdout([]string{"setup", "--config", cfg, "--cadir", GinkgoT().TempDir(),
			"--encrypt-ca-key", "--ca-key-passphrase-file", "hunter2"})

		Expect(err).To(MatchError(And(
			ContainSubstring("reading --ca-key-passphrase-file: no such file"), Not(ContainSubstring("hunter2")))))
	})
})

// bundleOnDisk returns every certificate in the cadir's CA bundle.
func bundleOnDisk(caDir string) []*x509.Certificate {
	GinkgoHelper()
	rest, err := os.ReadFile(filepath.Join(caDir, "ca_crt.pem"))
	Expect(err).NotTo(HaveOccurred(), "reading the CA bundle")
	var certs []*x509.Certificate
	for block, rest := pem.Decode(rest); block != nil; block, rest = pem.Decode(rest) {
		cert, err := x509.ParseCertificate(block.Bytes)
		Expect(err).NotTo(HaveOccurred(), "parsing the CA bundle")
		certs = append(certs, cert)
	}
	return certs
}

// afterBootstrap is a log destination that calls itself when the bootstrap logs
// that it completed, before setup reads the CRL back.
type afterBootstrap func() error

func (f afterBootstrap) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("CA certificate and key bootstrapped")) {
		if err := f(); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// runAfterBootstrap logs to fn for the rest of the spec. Setting the default
// logger also redirects the log package, which setting it back does not undo,
// and a leftover fn would run in the specs that follow.
func runAfterBootstrap(fn afterBootstrap) {
	orig, out, flags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(fn, nil)))
	DeferCleanup(func() {
		slog.SetDefault(orig)
		log.SetOutput(out)
		log.SetFlags(flags)
	})
}

var _ = Describe("setup subcommand root key", func() {
	var (
		cfg    string
		caDir  string
		outDir string
	)

	BeforeEach(func() {
		saveCtlGlobals()
		clearCtlEnv()
		cfg = writeTempCtlConfig("")
		GinkgoT().Setenv(ca.DefaultPassphraseEnvVar, "")
		caDir = GinkgoT().TempDir()
		outDir = GinkgoT().TempDir()
	})

	setup := func(args ...string) (string, error) {
		GinkgoHelper()
		return captureStdout(append([]string{"setup", "--config", cfg}, args...))
	}

	// expectNothingWritten asserts that a refused run left the cadir as the
	// spec made it: empty, but for anything named in fixtures.
	expectNothingWritten := func(fixtures ...string) {
		GinkgoHelper()
		entries, err := os.ReadDir(caDir)
		Expect(err).NotTo(HaveOccurred())
		names := []string{}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		Expect(names).To(ConsistOf(fixtures), "a refused setup must write nothing")
	}

	It("creates a root certificate and a CA certificate, keeping the root key in the cadir", func() {
		out, err := setup("--cadir", caDir)
		Expect(err).NotTo(HaveOccurred())

		certs := bundleOnDisk(caDir)
		Expect(certs).To(HaveLen(2))
		Expect(certs[0].CheckSignatureFrom(certs[1])).To(Succeed())
		Expect(certs[1].CheckSignatureFrom(certs[1])).To(Succeed())
		Expect(filepath.Join(caDir, storage.RootKeyFileName)).To(BeARegularFile())
		Expect(out).To(ContainSubstring(strconv.Quote(certs[0].Subject.CommonName)))
		Expect(out).NotTo(ContainSubstring("Root key"))
	})

	// A second setup only reads the CA back, so the root key is none of its
	// business.
	It("says the root key is stored when it creates one, and not on a later run", func() {
		var logs bytes.Buffer
		orig := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		DeferCleanup(slog.SetDefault, orig)

		_, err := setup("--cadir", caDir)
		Expect(err).NotTo(HaveOccurred())
		Expect(logs.String()).To(ContainSubstring("The root key is stored"))
		logs.Reset()

		_, err = setup("--cadir", caDir)

		Expect(err).NotTo(HaveOccurred())
		Expect(logs.String()).NotTo(ContainSubstring("root key"))
	})

	It("writes the root key to --root-key-out and says what to do with it", func() {
		keyPath := filepath.Join(outDir, "root.pem")

		out, err := setup("--cadir", caDir, "--root-key-out", keyPath, "--root-key-unencrypted")
		Expect(err).NotTo(HaveOccurred())

		info, err := os.Stat(keyPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(info.Mode().Perm()).To(Equal(os.FileMode(0o600)))
		Expect(filepath.Join(caDir, storage.RootKeyFileName)).NotTo(BeAnExistingFile())

		keyPEM, err := os.ReadFile(keyPath)
		Expect(err).NotTo(HaveOccurred())
		certs := bundleOnDisk(caDir)
		Expect(certs).To(HaveLen(2))
		_, err = tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs[1].Raw}), keyPEM)
		Expect(err).NotTo(HaveOccurred(), "the file must hold the root certificate's key")

		blob, err := storage.New(caDir).GetCRL(context.Background())
		Expect(err).NotTo(HaveOccurred())
		crls, err := ca.DecodeCRLChain(blob)
		Expect(err).NotTo(HaveOccurred())
		Expect(crls).To(HaveLen(2))
		Expect(crls[1].CheckSignatureFrom(certs[1])).To(Succeed())

		realPath, err := filepath.EvalSymlinks(keyPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(out).To(ContainSubstring("Root key written to " + realPath + ", unencrypted: anyone who can read it"))
		Expect(out).To(ContainSubstring("offline"))
		Expect(out).To(ContainSubstring("expires " + crls[1].NextUpdate.UTC().Format(time.RFC3339)))
		Expect(out).To(ContainSubstring("docs/ca-key-security.md"))
	})

	// The file holds the only copy by then, so a later failure must not hide it.
	It("names the root key file even when the root CRL cannot be read back", func() {
		runAfterBootstrap(func() error { return os.Remove(filepath.Join(caDir, "ca_crl.pem")) })

		out, err := setup("--cadir", caDir, "--root-key-out", filepath.Join(outDir, "root.pem"), "--root-key-unencrypted")

		Expect(err).To(MatchError(ContainSubstring("reading the root CRL")))
		realDir, err := filepath.EvalSymlinks(outDir)
		Expect(err).NotTo(HaveOccurred())
		Expect(out).To(ContainSubstring("Root key written to " + filepath.Join(realDir, "root.pem") + ", unencrypted"))
	})

	DescribeTable("names the root key file even when the root certificate cannot be read back",
		func(spoil func(path string) error, want string) {
			runAfterBootstrap(func() error { return spoil(filepath.Join(caDir, "ca_crt.pem")) })

			out, err := setup("--cadir", caDir, "--root-key-out", filepath.Join(outDir, "root.pem"), "--root-key-unencrypted")

			Expect(err).To(MatchError(And(ContainSubstring("reading the root certificate: "), ContainSubstring(want))))
			realDir, err := filepath.EvalSymlinks(outDir)
			Expect(err).NotTo(HaveOccurred())
			Expect(out).To(ContainSubstring("Root key written to " + filepath.Join(realDir, "root.pem") + ", unencrypted"))
		},
		Entry("missing", os.Remove, "no such file"),
		Entry("not a certificate", func(path string) error {
			return os.WriteFile(path, []byte("junk"), 0o644)
		}, "no CERTIFICATE blocks"),
	)

	Context("when the published chain is not the CA certificate's CRL and then the root's", func() {
		var rootCRL *x509.RevocationList

		// setupWithChain runs setup with the chain the bootstrap published
		// replaced by what arrange makes of its two CRLs.
		setupWithChain := func(arrange func(own, root *x509.RevocationList) []*x509.RevocationList) (string, error) {
			GinkgoHelper()
			runAfterBootstrap(func() error {
				path := filepath.Join(caDir, "ca_crl.pem")
				blob, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				crls, err := ca.DecodeCRLChain(blob)
				if err != nil {
					return err
				}
				rootCRL = crls[1]
				var chain []byte
				for _, crl := range arrange(crls[0], crls[1]) {
					chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crl.Raw})...)
				}
				return os.WriteFile(path, chain, 0o644)
			})

			out, err := setup("--cadir", caDir, "--root-key-out", filepath.Join(outDir, "root.pem"), "--root-key-unencrypted")
			Expect(rootCRL).NotTo(BeNil(), "the chain was never replaced")
			return out, err
		}

		DescribeTable("reports the expiry of the root certificate's CRL",
			func(arrange func(own, root *x509.RevocationList) []*x509.RevocationList) {
				out, err := setupWithChain(arrange)

				Expect(err).NotTo(HaveOccurred())
				Expect(out).To(ContainSubstring("The root CRL expires " + rootCRL.NextUpdate.UTC().Format(time.RFC3339)))
			},
			Entry("with the root's first", func(own, root *x509.RevocationList) []*x509.RevocationList {
				return []*x509.RevocationList{root, own}
			}),
			Entry("with a third CRL between them", func(own, root *x509.RevocationList) []*x509.RevocationList {
				return []*x509.RevocationList{own, own, root}
			}),
		)

		It("fails when none of them is the root certificate's", func() {
			out, err := setupWithChain(func(own, _ *x509.RevocationList) []*x509.RevocationList {
				return []*x509.RevocationList{own, own}
			})

			Expect(err).To(MatchError(ContainSubstring("reading the root CRL: none of the 2 CRLs in " + caDir + " is the root certificate's")))
			Expect(out).To(ContainSubstring("Root key written to"))
			Expect(out).NotTo(ContainSubstring("The root CRL expires"))
		})
	})

	// write puts content in a file outside the cadir and returns its path.
	write := func(name, content string) string {
		GinkgoHelper()
		path := filepath.Join(outDir, name)
		Expect(os.WriteFile(path, []byte(content), 0o600)).To(Succeed())
		return path
	}

	It("encrypts the root key under its own passphrase, with the CA key encrypted at rest", func() {
		keyPath := filepath.Join(outDir, "root.pem")
		caPass, rootPass := write("ca-pass", "at rest\n"), write("root-pass", "offline\n")

		out, err := setup("--cadir", caDir, "--root-key-out", keyPath, "--root-key-passphrase-file", rootPass,
			"--encrypt-ca-key", "--ca-key-passphrase-file", caPass)

		Expect(err).NotTo(HaveOccurred())
		info, err := os.Stat(keyPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(info.Mode().Perm()).To(Equal(os.FileMode(0o600)))
		Expect(filepath.Join(caDir, storage.RootKeyFileName)).NotTo(BeAnExistingFile())
		keyPEM, err := os.ReadFile(keyPath)
		Expect(err).NotTo(HaveOccurred())
		block, _ := pem.Decode(keyPEM)
		Expect(block).NotTo(BeNil())
		key, err := pkcs8enc.Decrypt(block.Bytes, []byte("offline"))
		Expect(err).NotTo(HaveOccurred())
		root, ok := bundleOnDisk(caDir)[1].PublicKey.(interface{ Equal(crypto.PublicKey) bool })
		Expect(ok).To(BeTrue())
		Expect(root.Equal(key.Public())).To(BeTrue())
		_, err = pkcs8enc.Decrypt(block.Bytes, []byte("at rest"))
		Expect(err).To(HaveOccurred())
		Expect(os.ReadFile(filepath.Join(caDir, "ca_key.pem"))).To(ContainSubstring("BEGIN ENCRYPTED PRIVATE KEY"))

		Expect(out).To(And(
			ContainSubstring("encrypted under the passphrase in the file given to --root-key-passphrase-file"),
			Not(ContainSubstring(rootPass)),
			ContainSubstring("Move it offline"),
			Not(ContainSubstring("unencrypted"))))
	})

	DescribeTable("refuses anything but one choice of form for --root-key-out, writing nothing",
		func(want string, args func() []string) {
			keyPath := filepath.Join(outDir, "root.pem")

			out, err := setup(append([]string{"--cadir", caDir, "--root-key-out", keyPath}, args()...)...)

			Expect(err).To(MatchError(And(ContainSubstring("--root-key-passphrase-file"), ContainSubstring(want))))
			Expect(err).NotTo(MatchError(ContainSubstring("secret")))
			Expect(out).To(BeEmpty())
			Expect(keyPath).NotTo(BeAnExistingFile())
			expectNothingWritten()
		},
		Entry("neither", "or --root-key-unencrypted", func() []string { return nil }),
		Entry("neither, beside --encrypt-ca-key", "or --root-key-unencrypted", func() []string {
			return []string{"--encrypt-ca-key", "--ca-key-passphrase-file", write("ca-pass", "secret")}
		}),
		Entry("both", "or --root-key-unencrypted", func() []string {
			return []string{"--root-key-passphrase-file", write("pass", "secret"), "--root-key-unencrypted"}
		}),
		Entry("an empty passphrase file", "is empty", func() []string {
			return []string{"--root-key-passphrase-file", write("pass", "")}
		}),
		Entry("a missing passphrase file", "no such file", func() []string {
			return []string{"--root-key-passphrase-file", filepath.Join(outDir, "missing")}
		}),
		Entry("the passphrase in place of its file", "no such file", func() []string {
			return []string{"--root-key-passphrase-file", "secret"}
		}),
		Entry("an empty passphrase file name", "no such file", func() []string {
			return []string{"--root-key-passphrase-file", ""}
		}),
		Entry("a passphrase openssl cannot read", "longer than", func() []string {
			return []string{"--root-key-passphrase-file", write("pass", strings.Repeat("secret", 200))}
		}),
		Entry("a passphrase file in CRLF, which openssl reads otherwise", "remove the carriage return", func() []string {
			return []string{"--root-key-passphrase-file", write("pass", "secret\r\n")}
		}),
		Entry("the CA key passphrase, from its file", "is the CA key passphrase", func() []string {
			return []string{"--root-key-passphrase-file", write("pass", "secret\n"),
				"--encrypt-ca-key", "--ca-key-passphrase-file", write("ca-pass", "secret")}
		}),
		Entry("the CA key passphrase, from the environment", "is the CA key passphrase", func() []string {
			GinkgoT().Setenv(ca.DefaultPassphraseEnvVar, "secret")
			return []string{"--root-key-passphrase-file", write("pass", "secret\n"), "--encrypt-ca-key"}
		}),
		Entry("the CA key passphrase, configured without --encrypt-ca-key", "is the CA key passphrase", func() []string {
			return []string{"--root-key-passphrase-file", write("pass", "secret\n"),
				"--ca-key-passphrase-file", write("ca-pass", "secret")}
		}),
	)

	It("accepts a passphrase where no CA key passphrase is configured to compare it with", func() {
		keyPath := filepath.Join(outDir, "root.pem")

		_, err := setup("--cadir", caDir, "--root-key-out", keyPath,
			"--root-key-passphrase-file", write("pass", "offline\n"))

		Expect(err).NotTo(HaveOccurred())
		Expect(os.ReadFile(keyPath)).To(ContainSubstring("BEGIN ENCRYPTED PRIVATE KEY"))
	})

	DescribeTable("refuses a choice of form without --root-key-out, writing nothing",
		func(args ...string) {
			_, err := setup(append([]string{"--cadir", caDir}, args...)...)

			Expect(err).To(MatchError(ContainSubstring("only apply to --root-key-out")))
			expectNothingWritten()
		},
		Entry("a passphrase file", "--root-key-passphrase-file", "pass"),
		Entry("unencrypted", "--root-key-unencrypted"),
	)

	DescribeTable("refuses a path inside --cadir before writing anything",
		// prepare returns the --cadir and --root-key-out to pass, and what it
		// put in the cadir itself.
		func(prepare func() (string, string, []string)) {
			dirArg, keyPath, fixtures := prepare()

			_, err := setup("--cadir", dirArg, "--root-key-out", keyPath, "--root-key-unencrypted")

			Expect(err).To(MatchError(ContainSubstring("is inside --cadir")))
			expectNothingWritten(fixtures...)
		},
		Entry("directly", func() (string, string, []string) {
			return caDir, filepath.Join(caDir, "root.pem"), nil
		}),
		Entry("the cadir itself", func() (string, string, []string) {
			return caDir, caDir, nil
		}),
		Entry("through ..", func() (string, string, []string) {
			return caDir, caDir + "/../" + filepath.Base(caDir) + "/root.pem", nil
		}),
		Entry("through a symlinked parent", func() (string, string, []string) {
			link := filepath.Join(outDir, "link")
			Expect(os.Symlink(caDir, link)).To(Succeed())
			return caDir, filepath.Join(link, "root.pem"), nil
		}),
		Entry("through .. after a symlink, which is not where the text points", func() (string, string, []string) {
			Expect(os.Mkdir(filepath.Join(caDir, "sub"), 0o700)).To(Succeed())
			link := filepath.Join(outDir, "link")
			Expect(os.Symlink(filepath.Join(caDir, "sub"), link)).To(Succeed())
			return caDir, link + "/../root.pem", []string{"sub"}
		}),
		Entry("with --cadir itself a symlink", func() (string, string, []string) {
			link := filepath.Join(outDir, "cadir-link")
			Expect(os.Symlink(caDir, link)).To(Succeed())
			return link, filepath.Join(caDir, "root.pem"), nil
		}),
		Entry("below a directory that does not exist yet", func() (string, string, []string) {
			return caDir, filepath.Join(caDir, "missing", "root.pem"), nil
		}),
	)

	It("refuses a path whose directory does not exist, without creating it", func() {
		missing := filepath.Join(outDir, "missing")

		_, err := setup("--cadir", caDir, "--root-key-out", filepath.Join(missing, "root.pem"), "--root-key-unencrypted")

		Expect(err).To(MatchError(ContainSubstring("--root-key-out")))
		Expect(err).To(MatchError(os.ErrNotExist))
		Expect(missing).NotTo(BeAnExistingFile())
		expectNothingWritten()
	})

	DescribeTable("refuses a value that names no file",
		func(keyPath func() string) {
			_, err := setup("--cadir", caDir, "--root-key-out", keyPath(), "--root-key-unencrypted")

			Expect(err).To(MatchError(ContainSubstring("--root-key-out must name a file")))
			expectNothingWritten()
		},
		Entry("empty, as an unset shell variable gives", func() string { return "" }),
		Entry("a trailing slash", func() string { return outDir + "/" }),
		Entry("a final ..", func() string { return outDir + "/.." }),
	)

	DescribeTable("refuses an existing path and leaves the cadir empty",
		func(create func(path string)) {
			keyPath := filepath.Join(outDir, "root.pem")
			create(keyPath)

			_, err := setup("--cadir", caDir, "--root-key-out", keyPath, "--root-key-unencrypted")

			Expect(err).To(MatchError(ContainSubstring("already exists")))
			expectNothingWritten()
		},
		Entry("a file", func(path string) {
			Expect(os.WriteFile(path, []byte("keep me"), 0o600)).To(Succeed())
		}),
		Entry("a dangling symlink", func(path string) {
			Expect(os.Symlink(filepath.Join(filepath.Dir(path), "nowhere"), path)).To(Succeed())
		}),
	)

	It("refuses against a cadir that already has a CA certificate", func() {
		seedExistingCA(caDir, "already-here.example.com")
		// Without the seeded root key, so that one appearing would show.
		Expect(os.Remove(filepath.Join(caDir, storage.RootKeyFileName))).To(Succeed())
		_, before := caOnDisk(caDir)
		keyPath := filepath.Join(outDir, "root.pem")

		out, err := setup("--cadir", caDir, "--root-key-out", keyPath, "--root-key-unencrypted")

		Expect(err).To(MatchError(ContainSubstring("already holds a CA certificate")))
		Expect(out).To(BeEmpty())
		Expect(keyPath).NotTo(BeAnExistingFile())
		Expect(filepath.Join(caDir, storage.RootKeyFileName)).NotTo(BeAnExistingFile())
		_, after := caOnDisk(caDir)
		Expect(after).To(Equal(before))
	})

	It("resolves a relative --root-key-out from the working directory", func() {
		GinkgoT().Chdir(outDir)

		out, err := setup("--cadir", caDir, "--root-key-out", "root.pem", "--root-key-unencrypted")

		Expect(err).NotTo(HaveOccurred())
		Expect(filepath.Join(outDir, "root.pem")).To(BeARegularFile())
		realDir, err := filepath.EvalSymlinks(outDir)
		Expect(err).NotTo(HaveOccurred())
		Expect(out).To(ContainSubstring("Root key written to " + filepath.Join(realDir, "root.pem")))
	})

	DescribeTable("refuses a relative --root-key-out that resolves inside --cadir",
		// prepare returns the working directory and the path to pass from it.
		func(prepare func() (string, string)) {
			wd, keyPath := prepare()
			GinkgoT().Chdir(wd)

			_, err := setup("--cadir", caDir, "--root-key-out", keyPath, "--root-key-unencrypted")

			Expect(err).To(MatchError(ContainSubstring("is inside --cadir")))
			expectNothingWritten()
		},
		Entry("from the cadir", func() (string, string) { return caDir, "root.pem" }),
		Entry("from a sibling, through ..", func() (string, string) {
			Expect(filepath.Dir(outDir)).To(Equal(filepath.Dir(caDir)))
			return outDir, filepath.Join("..", filepath.Base(caDir), "root.pem")
		}),
	)
})
