//go:build !windows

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

package storage

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// expectRootKeyRoundTrip saves, reads and deletes the root key through b, which
// holds none. The backend integration suites run it too.
func expectRootKeyRoundTrip(b Backend) {
	GinkgoHelper()
	ctx := context.Background()
	s := NewWithBackend(b, "")
	key := []byte("root-key-pem")
	expectAbsent := func() {
		GinkgoHelper()
		Expect(s.HasCARootKey(ctx)).To(BeFalse())
		_, err := s.GetCARootKey(ctx)
		Expect(err).To(MatchError(fs.ErrNotExist))
	}

	expectAbsent()
	Expect(s.SaveCARootKey(ctx, key)).To(Succeed())
	Expect(s.HasCARootKey(ctx)).To(BeTrue())
	Expect(s.GetCARootKey(ctx)).To(Equal(key))
	Expect(s.HasCAKey(ctx)).To(BeFalse(), "the CA key is a different blob")
	Expect(s.DeleteCARootKey(ctx)).To(Succeed())
	expectAbsent()
	Expect(s.DeleteCARootKey(ctx)).To(MatchError(fs.ErrNotExist))
}

var _ = Describe("the root key blob", func() {
	var (
		ctx   context.Context
		caDir string
		key   = []byte("root-key-pem")
	)

	BeforeEach(func() {
		ctx = context.Background()
		caDir = GinkgoT().TempDir()
	})

	// open builds the service the way the server does, so the ca_key_file
	// override is wired by the same code.
	open := func(spec BackendSpec) *StorageService {
		GinkgoHelper()
		s, err := NewServiceFromSpec(spec)
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(s.Backend().Close)
		Expect(s.Backend().EnsureReady(ctx)).To(Succeed())
		return s
	}

	It("round-trips, and is gone after a delete", func() {
		expectRootKeyRoundTrip(open(BackendSpec{LocalDir: caDir}).Backend())
	})

	It("is written to the cadir at 0600 whatever the umask", func() {
		old := syscall.Umask(0)
		DeferCleanup(syscall.Umask, old)

		s := open(BackendSpec{LocalDir: caDir})
		Expect(s.SaveCARootKey(ctx, key)).To(Succeed())

		path := filepath.Join(caDir, RootKeyFileName)
		Expect(s.CARootKeyPath()).To(Equal(path))
		info, err := os.Stat(path)
		Expect(err).NotTo(HaveOccurred())
		Expect(info.Mode().Perm()).To(Equal(os.FileMode(0o600)))
	})

	It("is written beside ca_key_file, never to the backend", func() {
		keyDir := GinkgoT().TempDir()
		s := open(BackendSpec{LocalDir: caDir, CAKeyFile: filepath.Join(keyDir, "ca_key.pem")})
		Expect(s.SaveCARootKey(ctx, key)).To(Succeed())

		path := filepath.Join(keyDir, RootKeyFileName)
		Expect(s.CARootKeyPath()).To(Equal(path))
		Expect(os.ReadFile(path)).To(Equal(key))
		overlay, ok := s.Backend().(*OverlayBackend)
		Expect(ok).To(BeTrue())
		Expect(overlay.Unwrap().Exists(ctx, KeyCARootKey)).To(BeFalse())
		Expect(s.GetCARootKey(ctx)).To(Equal(key))
	})

	It("has no path on a backend that keeps no file for it", func() {
		// Embedding the interface hides the filesystem backend's Path.
		s := NewWithBackend(struct{ Backend }{NewFilesystemBackend(caDir)}, "")
		Expect(s.CARootKeyPath()).To(BeEmpty())
	})

	It("is located by its path, or by its blob name where it has none", func() {
		Expect(open(BackendSpec{LocalDir: caDir}).CARootKeyLocation()).To(
			Equal(filepath.Join(caDir, RootKeyFileName)))
		pathless := NewWithBackend(struct{ Backend }{NewFilesystemBackend(caDir)}, "")
		Expect(pathless.CARootKeyLocation()).To(Equal("blob root_key"))
	})

	DescribeTable("refuses a configuration that would put the root key on another file",
		func(spec func() BackendSpec, want ...string) {
			s, err := NewServiceFromSpec(spec())

			Expect(s).To(BeNil())
			for _, part := range want {
				Expect(err).To(MatchError(ContainSubstring(part)))
			}
		},
		Entry("ca_cert_file at the root key's path beside ca_key_file", func() BackendSpec {
			return BackendSpec{
				LocalDir:   caDir,
				CAKeyFile:  filepath.Join(caDir, "keys", "ca_key.pem"),
				CACertFile: caDir + "/keys/./" + RootKeyFileName,
			}
		}, "ca_cert_file", RootKeyFileName),
		Entry("ca_cert_file at that path through a symlinked cadir", func() BackendSpec {
			link := filepath.Join(GinkgoT().TempDir(), "link")
			Expect(os.Symlink(caDir, link)).To(Succeed())
			return BackendSpec{
				LocalDir:   link,
				CAKeyFile:  filepath.Join(caDir, "ca_key.pem"),
				CACertFile: filepath.Join(link, RootKeyFileName),
			}
		}, "ca_cert_file", RootKeyFileName),
		Entry("a ca_cert_file that cannot be resolved to compare the two", func() BackendSpec {
			loop := filepath.Join(GinkgoT().TempDir(), "loop")
			Expect(os.Symlink(loop, loop)).To(Succeed())
			return BackendSpec{
				LocalDir:   caDir,
				CAKeyFile:  filepath.Join(caDir, "keys", "ca_key.pem"),
				CACertFile: filepath.Join(loop, "ca_crt.pem"),
			}
		}, "resolving ca_cert_file", "ca_crt.pem"),
		Entry("a ca_key_file that cannot be resolved to compare the two", func() BackendSpec {
			loop := filepath.Join(GinkgoT().TempDir(), "loop")
			Expect(os.Symlink(loop, loop)).To(Succeed())
			return BackendSpec{
				LocalDir:   caDir,
				CAKeyFile:  filepath.Join(loop, "ca_key.pem"),
				CACertFile: filepath.Join(caDir, "ca_crt.pem"),
			}
		}, "resolving the root key path", RootKeyFileName),
	)

	// Earlier releases ignored a root_key.pem, which OpenVox Server leaves in its
	// cadir and generate writes to private/ for certname "root". So does this one.
	Describe("a root_key.pem vx-cadno did not write", func() {
		// plant writes one that would be refused were it used: world-readable,
		// and no key at all.
		plant := func(dir string) string {
			GinkgoHelper()
			Expect(os.MkdirAll(dir, 0o750)).To(Succeed())
			path := filepath.Join(dir, "root_key.pem")
			Expect(os.WriteFile(path, []byte("not a key"), 0o600)).To(Succeed())
			Expect(os.Chmod(path, 0o644)).To(Succeed())
			return path
		}

		DescribeTable("is neither used, judged, migrated nor overwritten",
			func(place func() (BackendSpec, string)) {
				spec, dir := place()
				planted := plant(dir)
				s := open(spec)
				Expect(s.SaveCACert(ctx, []byte("ca-cert-pem"))).To(Succeed())

				Expect(s.HasCARootKey(ctx)).To(BeFalse())
				_, err := s.GetCARootKey(ctx)
				Expect(err).To(MatchError(fs.ErrNotExist))
				Expect(s.CheckKeyPermissions()).To(BeEmpty())

				dst := open(BackendSpec{LocalDir: GinkgoT().TempDir()})
				_, err = MigrateService(ctx, s, dst, MigrateOptions{
					CAKey: func(key string, _ []byte) ([]byte, error) {
						return nil, fmt.Errorf("asked to prepare %s", key)
					},
				})
				Expect(err).NotTo(HaveOccurred())
				Expect(dst.HasCARootKey(ctx)).To(BeFalse())

				Expect(s.SaveCARootKey(ctx, key)).To(Succeed())
				Expect(s.GetCARootKey(ctx)).To(Equal(key))
				Expect(s.DeleteCARootKey(ctx)).To(Succeed())
				Expect(os.ReadFile(planted)).To(Equal([]byte("not a key")))
			},
			Entry("in the cadir", func() (BackendSpec, string) {
				return BackendSpec{LocalDir: caDir}, caDir
			}),
			Entry("in the cadir, with ca_key_file elsewhere", func() (BackendSpec, string) {
				return BackendSpec{LocalDir: caDir, CAKeyFile: filepath.Join(GinkgoT().TempDir(), "ca_key.pem")}, caDir
			}),
			Entry("beside ca_key_file", func() (BackendSpec, string) {
				dir := GinkgoT().TempDir()
				return BackendSpec{LocalDir: caDir, CAKeyFile: filepath.Join(dir, "ca_key.pem")}, dir
			}),
		)

		It("may be the key of certname root, beside a ca_key_file in the private key directory", func() {
			private := filepath.Join(caDir, "private")
			s := open(BackendSpec{LocalDir: caDir, CAKeyFile: filepath.Join(private, "ca_key.pem")})
			certnameKey := s.PrivateKeyPath("root")
			Expect(certnameKey).To(Equal(filepath.Join(private, "root_key.pem")))
			Expect(os.WriteFile(certnameKey, []byte("certname-root-key"), 0o600)).To(Succeed())
			Expect(s.HasCARootKey(ctx)).To(BeFalse())

			Expect(s.SaveCARootKey(ctx, key)).To(Succeed())

			Expect(s.CARootKeyPath()).To(Equal(filepath.Join(private, RootKeyFileName)))
			Expect(s.GetCARootKey(ctx)).To(Equal(key))
			Expect(os.ReadFile(certnameKey)).To(Equal([]byte("certname-root-key")))
		})

		DescribeTable("may be what a setting names",
			func(spec func(path string) BackendSpec) {
				dir := GinkgoT().TempDir()
				_, err := NewServiceFromSpec(spec(filepath.Join(dir, "root_key.pem")))
				Expect(err).NotTo(HaveOccurred())
			},
			Entry("ca_key_file", func(path string) BackendSpec {
				return BackendSpec{LocalDir: caDir, CAKeyFile: path}
			}),
			Entry("ca_cert_file beside ca_key_file", func(path string) BackendSpec {
				return BackendSpec{
					LocalDir: caDir, CAKeyFile: filepath.Join(filepath.Dir(path), "ca_key.pem"), CACertFile: path,
				}
			}),
		)
	})

	// Every generated key is <certname>_key.pem, in a directory ca_key_file may
	// share, so the root key's name must not be one.
	It("has a file name no generated key can have", func() {
		Expect(RootKeyFileName).NotTo(HaveSuffix("_key.pem"))
	})

	DescribeTable("is judged by CheckKeyPermissions",
		func(viaCAKeyFile bool, mode os.FileMode, world bool) {
			spec, dir := BackendSpec{LocalDir: caDir}, caDir
			if viaCAKeyFile {
				dir = GinkgoT().TempDir()
				spec.CAKeyFile = filepath.Join(dir, "ca_key.pem")
			}
			s := open(spec)
			Expect(s.SaveCARootKey(ctx, key)).To(Succeed())
			path := filepath.Join(dir, RootKeyFileName)
			Expect(s.CheckKeyPermissions()).To(BeEmpty(), "at 0600")
			Expect(os.Chmod(path, mode)).To(Succeed())

			warnings := s.CheckKeyPermissions()
			Expect(warnings).To(HaveLen(1))
			Expect(warnings[0].Path).To(Equal(path))
			Expect(warnings[0].Mode).To(Equal(mode))
			Expect(warnings[0].WorldAccessible()).To(Equal(world))
		},
		Entry("in the cadir, world-readable", false, os.FileMode(0o644), true),
		Entry("in the cadir, group-readable", false, os.FileMode(0o640), false),
		Entry("beside ca_key_file, world-readable", true, os.FileMode(0o644), true),
		Entry("beside ca_key_file, group-readable", true, os.FileMode(0o640), false),
	)

	It("is judged in the cadir when only ca_cert_file is overridden", func() {
		s := open(BackendSpec{LocalDir: caDir, CACertFile: filepath.Join(GinkgoT().TempDir(), "ca_crt.pem")})
		Expect(s.SaveCARootKey(ctx, key)).To(Succeed())
		path := filepath.Join(caDir, RootKeyFileName)
		Expect(os.Chmod(path, 0o644)).To(Succeed())
		Expect(s.CheckKeyPermissions()).To(ConsistOf(KeyPermWarning{Path: path, Mode: 0o644}))
	})

	// A link where the key belongs is a key that is meant to be there, as for
	// the CA key: absent would have migrate skip it, and a write or a delete
	// would replace or remove the link.
	DescribeTable("fails, rather than reading as absent, when its file is a link that leads nowhere",
		func(viaCAKeyFile bool) {
			spec, dir := BackendSpec{LocalDir: caDir}, caDir
			if viaCAKeyFile {
				dir = GinkgoT().TempDir()
				spec.CAKeyFile = filepath.Join(dir, "ca_key.pem")
			}
			s := open(spec)
			path, target := filepath.Join(dir, RootKeyFileName), filepath.Join(dir, "gone.pem")
			Expect(os.Symlink(target, path)).To(Succeed())

			_, getErr := s.GetCARootKey(ctx)
			_, hasErr := s.HasCARootKey(ctx)
			for _, err := range []error{getErr, hasErr, s.SaveCARootKey(ctx, key), s.DeleteCARootKey(ctx)} {
				Expect(err).To(MatchError(ErrRootKeyLinkBroken))
				Expect(err).NotTo(MatchError(fs.ErrNotExist), "callers read ErrNotExist as no key")
			}
			Expect(os.Readlink(path)).To(Equal(target), "the link is left in place")

			_, err := MigrateService(ctx, s, open(BackendSpec{LocalDir: GinkgoT().TempDir()}), MigrateOptions{})
			Expect(err).To(MatchError(ErrRootKeyLinkBroken))
		},
		Entry("in the cadir", false),
		Entry("beside ca_key_file", true),
	)

	// Only the root key's path is one vx-cadno chose.
	DescribeTable("leaves the other overrides reading as absent when they are links that lead nowhere",
		func(blob string, spec func(path string) BackendSpec) {
			path := filepath.Join(GinkgoT().TempDir(), "link.pem")
			b := open(spec(path)).Backend()
			dangle := func() {
				GinkgoHelper()
				Expect(os.Symlink(path+".gone", path)).To(Succeed())
			}

			dangle()
			Expect(b.Exists(ctx, blob)).To(BeFalse())
			_, err := b.Get(ctx, blob)
			Expect(err).To(MatchError(fs.ErrNotExist))
			Expect(b.Delete(ctx, blob)).To(Succeed())

			dangle()
			Expect(b.Put(ctx, blob, []byte("pem"), BlobPrivate)).To(Succeed())
			Expect(b.Get(ctx, blob)).To(Equal([]byte("pem")))
		},
		Entry("ca_key_file", KeyCAKey, func(path string) BackendSpec {
			return BackendSpec{LocalDir: caDir, CAKeyFile: path}
		}),
		Entry("ca_cert_file", KeyCACert, func(path string) BackendSpec {
			return BackendSpec{LocalDir: caDir, CACertFile: path}
		}),
	)

	It("is read through a link that leads somewhere", func() {
		// The shape of a Kubernetes Secret volume.
		dir := GinkgoT().TempDir()
		Expect(os.WriteFile(filepath.Join(dir, "data"), key, 0o600)).To(Succeed())
		Expect(os.Symlink("data", filepath.Join(dir, RootKeyFileName))).To(Succeed())
		s := open(BackendSpec{LocalDir: caDir, CAKeyFile: filepath.Join(dir, "ca_key.pem")})
		Expect(s.GetCARootKey(ctx)).To(Equal(key))
		Expect(s.HasCARootKey(ctx)).To(BeTrue())
	})

	It("refuses a ca_key_file with the root key's file name, which would make the two keys one file", func() {
		path := filepath.Join(GinkgoT().TempDir(), RootKeyFileName)
		_, err := NewServiceFromSpec(BackendSpec{LocalDir: caDir, CAKeyFile: path})
		Expect(err).To(MatchError(And(ContainSubstring("ca_key_file"), ContainSubstring(path))))
	})

	DescribeTable("is migrated only when the source holds one",
		func(present bool) {
			src := open(BackendSpec{LocalDir: caDir})
			Expect(src.SaveCACert(ctx, []byte("ca-cert-pem"))).To(Succeed())
			if present {
				Expect(src.SaveCARootKey(ctx, key)).To(Succeed())
			}
			dst := open(BackendSpec{LocalDir: GinkgoT().TempDir()})

			report, err := MigrateService(ctx, src, dst, MigrateOptions{})
			Expect(err).NotTo(HaveOccurred())
			Expect(dst.HasCARootKey(ctx)).To(Equal(present))
			if !present {
				Expect(report.Singletons).To(Equal(1))
				return
			}
			Expect(report.Singletons).To(Equal(2))
			Expect(dst.GetCARootKey(ctx)).To(Equal(key))
			info, err := os.Stat(dst.CARootKeyPath())
			Expect(err).NotTo(HaveOccurred())
			Expect(info.Mode().Perm()).To(Equal(os.FileMode(0o600)))
		},
		Entry("present", true),
		Entry("absent", false),
	)
})
