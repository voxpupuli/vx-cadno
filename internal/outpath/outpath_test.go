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

package outpath_test

import (
	"os"
	"path/filepath"
	"syscall"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/voxpupuli/vx-cadno/internal/outpath"
)

var _ = Describe("Outside", func() {
	var base, store, elsewhere string

	BeforeEach(func() {
		var err error
		base, err = filepath.EvalSymlinks(GinkgoT().TempDir())
		Expect(err).NotTo(HaveOccurred())
		store = filepath.Join(base, "store")
		elsewhere = filepath.Join(base, "elsewhere")
		Expect(os.MkdirAll(filepath.Join(store, "private"), 0o755)).To(Succeed())
		Expect(os.Mkdir(elsewhere, 0o755)).To(Succeed())
		Expect(os.Symlink(store, filepath.Join(base, "link"))).To(Succeed())
		Expect(os.Symlink(filepath.Join(store, "private"), filepath.Join(elsewhere, "private"))).To(Succeed())
	})

	resolve := func(out, dir string) (string, error) {
		return outpath.Outside("--out", out, "the store directory", dir)
	}

	It("returns the path to create, whether or not it exists", func() {
		want := filepath.Join(elsewhere, "key.pem")
		Expect(resolve(want, store)).To(Equal(want))
		Expect(os.WriteFile(want, nil, 0o600)).To(Succeed())
		Expect(resolve(want, store)).To(Equal(want))
	})

	It("makes a relative path absolute", func() {
		GinkgoT().Chdir(elsewhere)
		Expect(resolve("key.pem", store)).To(Equal(filepath.Join(elsewhere, "key.pem")))
	})

	It("accepts any directory when there is none to stay outside", func() {
		want := filepath.Join(store, "key.pem")
		Expect(resolve(want, "")).To(Equal(want))
	})

	DescribeTable("refuses a path inside the directory",
		func(out func() string) {
			_, err := resolve(out(), store)
			Expect(err).To(MatchError(ContainSubstring("is inside the store directory " + store)))
		},
		Entry("directly", func() string { return filepath.Join(store, "key.pem") }),
		Entry("below it", func() string { return filepath.Join(store, "private", "key.pem") }),
		Entry("through a symlink to it", func() string { return filepath.Join(base, "link", "key.pem") }),
		Entry("through .. after a symlink into it", func() string {
			// Cleaned as text this would be elsewhere/key.pem.
			return elsewhere + "/private/../key.pem"
		}),
	)

	DescribeTable("refuses what does not name a file",
		func(out string) {
			_, err := resolve(out, store)
			Expect(err).To(MatchError(ContainSubstring("--out must name a file")))
		},
		Entry("empty", ""),
		Entry("a trailing separator", "/tmp/"),
		Entry("a dot", "/tmp/."),
		Entry("a parent reference", "/tmp/.."),
	)

	It("refuses a directory that does not exist", func() {
		_, err := resolve(filepath.Join(base, "missing", "key.pem"), store)
		Expect(err).To(MatchError(ContainSubstring("the directory for --out must already exist")))
	})

	DescribeTable("refuses a path that crosses a regular file",
		func(out, dir, want string) {
			Expect(os.WriteFile(filepath.Join(base, "file"), nil, 0o600)).To(Succeed())
			_, err := resolve(filepath.Join(base, out), filepath.Join(base, dir))
			Expect(err).To(MatchError(syscall.ENOTDIR))
			Expect(err).To(MatchError(ContainSubstring(want)))
		},
		Entry("in the output path", "file/sub/key.pem", "store", "resolving --out: "),
		Entry("in the directory", "elsewhere/key.pem", "file/store", "resolving the store directory: "),
	)
})

var _ = Describe("Resolve", func() {
	var base string

	BeforeEach(func() {
		var err error
		base, err = filepath.EvalSymlinks(GinkgoT().TempDir())
		Expect(err).NotTo(HaveOccurred())
		Expect(os.MkdirAll(filepath.Join(base, "real", "sub"), 0o755)).To(Succeed())
		Expect(os.Mkdir(filepath.Join(base, "cwd"), 0o755)).To(Succeed())
		Expect(os.Symlink(filepath.Join(base, "real", "sub"), filepath.Join(base, "cwd", "link"))).To(Succeed())
	})

	DescribeTable("resolves a relative path against the working directory",
		func(path, want string) {
			GinkgoT().Chdir(filepath.Join(base, "cwd"))
			Expect(outpath.Resolve(path)).To(Equal(filepath.Join(base, want)))
		},
		Entry("plain", "key.pem", "cwd/key.pem"),
		Entry("through a symlink", "link/key.pem", "real/sub/key.pem"),
		// Cleaned as text this would be cwd/key.pem.
		Entry("through .. after a symlink", "link/../key.pem", "real/key.pem"),
	)

	It("appends the part that does not exist to the resolved part that does", func() {
		Expect(outpath.Resolve(filepath.Join(base, "cwd", "link", "missing", "key.pem"))).To(
			Equal(filepath.Join(base, "real", "sub", "missing", "key.pem")))
	})

	It("fails on a path whose parent is a regular file", func() {
		file := filepath.Join(base, "file")
		Expect(os.WriteFile(file, nil, 0o600)).To(Succeed())
		_, err := outpath.Resolve(filepath.Join(file, "key.pem"))
		Expect(err).To(MatchError(syscall.ENOTDIR))
	})
})
