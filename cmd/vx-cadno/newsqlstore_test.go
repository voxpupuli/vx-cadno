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
	"context"
	"crypto"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/uptrace/bun/driver/sqliteshim"

	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/storage"
	"github.com/voxpupuli/vx-cadno/internal/testutil"
)

// heldKeyProvider is a key provider that already holds key.
type heldKeyProvider struct{ key crypto.Signer }

func (p heldKeyProvider) Load(context.Context) (crypto.Signer, error) { return p.key, nil }

func (heldKeyProvider) Generate(context.Context, ca.KeyConfig) (crypto.Signer, error) {
	return nil, errors.New("a key already exists")
}

// The offline commands an operator runs before any server has started (#891),
// against a database nothing has used. Nothing here may prepare the store: its
// tables not existing yet is the condition under test.
//
// SQLite only. How each engine reports a missing table is covered beside the
// backend, in internal/storage's PostgreSQL and MySQL integration suites.
var _ = Describe("offline commands on a new SQL store", func() {
	var (
		dir    string
		dbPath string
		dsn    string
		chain  *testutil.TestChain
	)

	BeforeEach(func() {
		clearServerEnv()
		dir = GinkgoT().TempDir()
		dbPath = filepath.Join(dir, "ca.db")
		dsn = "file:" + dbPath
		cfg := filepath.Join(dir, "config.yaml")
		Expect(os.WriteFile(cfg, fmt.Appendf(nil,
			"cadir: %s\nstorage_backend: sqlite\nsql_dsn: %s\nca_key_algo: ecdsa\nca_key_size: 256\n",
			dir, dsn), 0o600)).To(Succeed())
		setEnv(configEnvVar, cfg)

		var err error
		chain, err = testutil.GenerateTestChain("unused.example.com")
		Expect(err).NotTo(HaveOccurred())
	})

	// openStore opens the database the commands used, without preparing it.
	openStore := func() *storage.StorageService {
		GinkgoHelper()
		backend, err := storage.NewSQLBackend(storage.SQLConfig{Dialect: storage.SQLitePure, DSN: dsn})
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = backend.Close() })
		return storage.NewWithBackend(backend, "")
	}

	// expectNoTables asserts that a command left the schema uncreated: no table
	// of any name, whichever reads tolerate a missing one. It opens the database
	// read-only, so it cannot create what it looks for, and one that was never
	// created has no tables either.
	expectNoTables := func() {
		GinkgoHelper()
		if _, err := os.Stat(dbPath); errors.Is(err, os.ErrNotExist) {
			return
		}
		db, err := sql.Open(sqliteshim.ShimName, dsn+"?mode=ro")
		Expect(err).NotTo(HaveOccurred())
		defer func() { _ = db.Close() }()

		var tables string
		Expect(db.QueryRow("SELECT COALESCE(GROUP_CONCAT(name), '') FROM sqlite_master").Scan(&tables)).To(Succeed())
		Expect(tables).To(BeEmpty(), "the command created tables")
	}

	writeBundle := func(pem []byte) string {
		GinkgoHelper()
		path := filepath.Join(dir, "chain.pem")
		Expect(os.WriteFile(path, pem, 0o600)).To(Succeed())
		return path
	}

	It("creates the CA key with csr, then installs the signed chain", func() {
		csrPEM, err := runCSR("--create-key", "--hostname", "puppet.example.com")
		Expect(err).NotTo(HaveOccurred())

		_, err = runImport("--cert-bundle",
			writeBundle(signCSRAsParent([]byte(csrPEM), chain.RootCert, chain.RootKey, chain.RootPEM)))
		Expect(err).NotTo(HaveOccurred())

		myCA := ca.New(openStore(), ca.AutosignConfig{Mode: "off"}, "puppet.example.com")
		Expect(myCA.Init(context.Background())).To(Succeed())
		Expect(myCA.CACert.Issuer.CommonName).To(Equal("Test Root CA"))
	})

	It("validates and then installs a chain whose key is at a key provider", func() {
		// With a key provisioned out of band, import-ca-cert is the first command
		// to write to the store, so it is the one that has to create the tables.
		original := newKeyProvider
		DeferCleanup(func() { newKeyProvider = original })
		newKeyProvider = func(context.Context, *serverConfig) (func() error, ca.KeyProvider, error) {
			return func() error { return nil }, heldKeyProvider{key: chain.RootKey}, nil
		}
		appendConfig(os.Getenv(configEnvVar), "ca_key_provider: openbao\n")
		bundle := writeBundle(chain.RootPEM)

		_, err := runImport("--cert-bundle", bundle, "--out", filepath.Join(dir, "validated.pem"))
		Expect(err).NotTo(HaveOccurred())
		expectNoTables()

		_, err = runImport("--cert-bundle", bundle)
		Expect(err).NotTo(HaveOccurred())
		stored, err := openStore().GetCACert(context.Background())
		Expect(err).NotTo(HaveOccurred())
		Expect(stored).To(Equal(chain.RootPEM))
	})

	It("says there is no CA key when csr is not asked to create one", func() {
		_, err := runCSR("--hostname", "puppet.example.com")
		Expect(err).To(MatchError(ContainSubstring("no CA key exists yet")))
		expectNoTables()
	})

	DescribeTable("says there is no CA key when import-ca-cert has none to match",
		func(args ...string) {
			_, err := runImport(append(args, "--cert-bundle", writeBundle(chain.RootPEM))...)
			Expect(err).To(MatchError(ContainSubstring("no CA key exists to match this certificate against")))
			expectNoTables()
		},
		Entry("installing the chain"),
		Entry("only validating it, with --out", "--out", "unused.pem"),
	)

	It("says there is no CA to issue from when generate runs", func() {
		_, _, err := runGenerate("--certname", "admin.example.com", "--ttl", "24h", "--key-out", filepath.Join(dir, "key.pem"))
		Expect(err).To(MatchError(ContainSubstring("no CA certificate or key exists")))
		expectNoTables()
	})
})
