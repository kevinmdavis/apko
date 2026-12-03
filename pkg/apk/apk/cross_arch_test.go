// Copyright 2026 Chainguard, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package apk

import (
	"fmt"
	"os"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCrossArchDisqualifyEdgeCases(t *testing.T) {
	ctx := t.Context()

	t.Run("single arch and empty maps skip disqualification", func(t *testing.T) {
		idx := []NamedIndex{filterTestIndex([]*Package{
			{Name: "foo", Version: "2-r0"},
		})}
		r := BuildPkgResolver(ctx, idx)

		for _, tc := range []struct {
			name string
			fn   func() ([]*RepositoryPackage, error)
		}{{
			name: "nil allArchs",
			fn: func() ([]*RepositoryPackage, error) {
				pkgs, _, err := r.Clone().GetPackagesWithDependencies(ctx, []string{"foo"}, nil)
				return pkgs, err
			},
		}, {
			name: "single entry allArchs",
			fn: func() ([]*RepositoryPackage, error) {
				pkgs, _, err := r.Clone().GetPackagesWithDependencies(ctx, []string{"foo"}, map[string][]NamedIndex{"x86_64": idx})
				return pkgs, err
			},
		}, {
			name: "nil byArch",
			fn: func() ([]*RepositoryPackage, error) {
				pkgs, _, err := r.Clone().GetPackagesWithDependenciesByArch(ctx, []string{"foo"}, nil)
				return pkgs, err
			},
		}, {
			name: "single entry byArch",
			fn: func() ([]*RepositoryPackage, error) {
				pkgs, _, err := r.Clone().GetPackagesWithDependenciesByArch(ctx, []string{"foo"}, map[string]*PkgResolver{"x86_64": r})
				return pkgs, err
			},
		}} {
			t.Run(tc.name, func(t *testing.T) {
				pkgs, err := tc.fn()
				require.NoError(t, err)
				require.Len(t, pkgs, 1)
				require.Equal(t, "foo-2-r0", pkgKey(pkgs[0].Package))
			})
		}
	})

	t.Run("empty sibling arch disqualifies all packages", func(t *testing.T) {
		x86Idx := []NamedIndex{filterTestIndex([]*Package{
			{Name: "foo", Version: "1-r0"},
		})}
		allArchs := map[string][]NamedIndex{
			"x86_64":  x86Idx,
			"aarch64": nil,
		}
		_, _, err := NewPkgResolver(ctx, x86Idx).GetPackagesWithDependencies(ctx, []string{"foo"}, allArchs)
		require.ErrorContains(t, err, `package "foo-1-r0.apk" not available for arch "aarch64"`)

		rX86 := BuildPkgResolver(ctx, x86Idx)
		rArm := BuildPkgResolver(ctx, nil)
		_, _, err = rX86.GetPackagesWithDependenciesByArch(ctx, []string{"foo"}, map[string]*PkgResolver{
			"x86_64":  rX86,
			"aarch64": rArm,
		})
		require.ErrorContains(t, err, `package "foo-1-r0.apk" not available for arch "aarch64"`)
	})

	t.Run("version constraint preserves both constraint and cross-arch reasons", func(t *testing.T) {
		x86Idx := []NamedIndex{filterTestIndex([]*Package{
			{Name: "foo", Version: "1.0-r0"},
			{Name: "foo", Version: "2.0-r0"},
		})}
		armIdx := []NamedIndex{filterTestIndex([]*Package{
			{Name: "foo", Version: "1.0-r0"},
		})}
		allArchs := map[string][]NamedIndex{
			"x86_64":  x86Idx,
			"aarch64": armIdx,
		}
		_, _, err := NewPkgResolver(ctx, x86Idx).GetPackagesWithDependencies(ctx, []string{"foo=2.0-r0"}, allArchs)
		require.ErrorContains(t, err, `"1.0-r0" does not satisfy "foo=2.0-r0"`)
		require.ErrorContains(t, err, `package "foo-2.0-r0.apk" not available for arch "aarch64"`)
	})

	t.Run("conflict disqualification keeps cross-arch reason", func(t *testing.T) {
		x86Idx := []NamedIndex{filterTestIndex([]*Package{
			{Name: "provider-a", Version: "1-r0", Provides: []string{"virt=1"}},
			{Name: "provider-b", Version: "1-r0", Provides: []string{"virt=2"}},
		})}
		armIdx := []NamedIndex{filterTestIndex([]*Package{
			{Name: "provider-a", Version: "1-r0", Provides: []string{"virt=1"}},
		})}
		allArchs := map[string][]NamedIndex{
			"x86_64":  x86Idx,
			"aarch64": armIdx,
		}
		_, _, err := NewPkgResolver(ctx, x86Idx).GetPackagesWithDependencies(ctx, []string{"provider-a", "provider-b"}, allArchs)
		require.ErrorContains(t, err, `package "provider-b-1-r0.apk" not available for arch "aarch64"`)
		require.NotContains(t, err.Error(), "already provides")
	})

	t.Run("exclusion keeps cross-arch reason", func(t *testing.T) {
		x86Idx := []NamedIndex{filterTestIndex([]*Package{
			{Name: "only-x86", Version: "1-r0", Provides: []string{"sh"}},
		})}
		armIdx := []NamedIndex{filterTestIndex([]*Package{
			{Name: "other", Version: "1-r0"},
		})}
		allArchs := map[string][]NamedIndex{
			"x86_64":  x86Idx,
			"aarch64": armIdx,
		}
		_, _, err := NewPkgResolver(ctx, x86Idx).GetPackagesWithDependencies(ctx, []string{"!sh", "only-x86"}, allArchs)
		require.ErrorContains(t, err, `package "only-x86-1-r0.apk" not available for arch "aarch64"`)
		require.NotContains(t, err.Error(), "excluded by !sh")
	})
}

func TestCrossArchVirtualProvides(t *testing.T) {
	ctx := t.Context()

	t.Run("virtual provider missing on sibling falls back to common provider", func(t *testing.T) {
		x86Idx := []NamedIndex{filterTestIndex([]*Package{
			{Name: "app", Version: "1-r0", Dependencies: []string{"so:libfoo.so.1"}},
			{Name: "libfoo", Version: "1.0-r0", Provides: []string{"so:libfoo.so.1=1.0"}},
			{Name: "libfoo", Version: "2.0-r0", Provides: []string{"so:libfoo.so.1=2.0"}},
		})}
		armIdx := []NamedIndex{filterTestIndex([]*Package{
			{Name: "app", Version: "1-r0", Dependencies: []string{"so:libfoo.so.1"}},
			{Name: "libfoo", Version: "1.0-r0", Provides: []string{"so:libfoo.so.1=1.0"}},
		})}
		allArchs := map[string][]NamedIndex{"x86_64": x86Idx, "aarch64": armIdx}

		pkgs, _, err := NewPkgResolver(ctx, x86Idx).GetPackagesWithDependencies(ctx, []string{"app"}, allArchs)
		require.NoError(t, err)
		require.Equal(t, []string{"libfoo-1.0-r0", "app-1-r0"}, []string{pkgKey(pkgs[0].Package), pkgKey(pkgs[1].Package)})
	})

	t.Run("sibling virtual provide does not satisfy real package name", func(t *testing.T) {
		// On aarch64, "other" provides "foo=2.0-r0", but there is no package named "foo" at 2.0-r0.
		x86Idx := []NamedIndex{filterTestIndex([]*Package{
			{Name: "foo", Version: "2.0-r0"},
		})}
		armIdx := []NamedIndex{filterTestIndex([]*Package{
			{Name: "other", Version: "2.0-r0", Provides: []string{"foo=2.0-r0"}},
		})}
		allArchs := map[string][]NamedIndex{"x86_64": x86Idx, "aarch64": armIdx}

		_, _, err := NewPkgResolver(ctx, x86Idx).GetPackagesWithDependencies(ctx, []string{"foo"}, allArchs)
		require.ErrorContains(t, err, `package "foo-2.0-r0.apk" not available for arch "aarch64"`)
	})

	t.Run("disqualified virtual provider reports its own package filename", func(t *testing.T) {
		x86Idx := []NamedIndex{filterTestIndex([]*Package{
			{Name: "prov-only", Version: "1.0-r0", Provides: []string{"cmd:tool=1.0"}},
		})}
		armIdx := []NamedIndex{filterTestIndex([]*Package{
			{Name: "unrelated", Version: "1.0-r0"},
		})}
		allArchs := map[string][]NamedIndex{"x86_64": x86Idx, "aarch64": armIdx}

		_, _, err := NewPkgResolver(ctx, x86Idx).GetPackagesWithDependencies(ctx, []string{"cmd:tool"}, allArchs)
		require.ErrorContains(t, err, `package "prov-only-1.0-r0.apk" not available for arch "aarch64"`)
	})
}

func TestCrossArchThreeArchesDeterministic(t *testing.T) {
	ctx := t.Context()

	x86Idx := []NamedIndex{filterTestIndex([]*Package{
		{Name: "only-x86", Version: "1-r0"},
		{Name: "no-riscv", Version: "1-r0"},
		{Name: "no-arm", Version: "1-r0"},
		{Name: "common", Version: "1-r0"},
		{Name: "common", Version: "2-r0"},
	})}
	armIdx := []NamedIndex{filterTestIndex([]*Package{
		{Name: "no-riscv", Version: "1-r0"},
		{Name: "common", Version: "1-r0"},
		{Name: "common", Version: "2-r0"},
	})}
	riscvIdx := []NamedIndex{filterTestIndex([]*Package{
		{Name: "no-arm", Version: "1-r0"},
		{Name: "common", Version: "1-r0"},
	})}

	allArchs := map[string][]NamedIndex{
		"x86_64":  x86Idx,
		"aarch64": armIdx,
		"riscv64": riscvIdx,
	}
	byArch := map[string]*PkgResolver{
		"x86_64":  BuildPkgResolver(ctx, x86Idx),
		"aarch64": BuildPkgResolver(ctx, armIdx),
		"riscv64": BuildPkgResolver(ctx, riscvIdx),
	}

	// Repeat to verify deterministic reporting of the lexicographically first missing arch.
	for range 20 {
		_, _, err := NewPkgResolver(ctx, x86Idx).GetPackagesWithDependencies(ctx, []string{"only-x86"}, allArchs)
		require.ErrorContains(t, err, `package "only-x86-1-r0.apk" not available for arch "aarch64"`)

		_, _, err = byArch["x86_64"].Clone().GetPackagesWithDependenciesByArch(ctx, []string{"only-x86"}, byArch)
		require.ErrorContains(t, err, `package "only-x86-1-r0.apk" not available for arch "aarch64"`)

		_, _, err = NewPkgResolver(ctx, x86Idx).GetPackagesWithDependencies(ctx, []string{"no-riscv"}, allArchs)
		require.ErrorContains(t, err, `package "no-riscv-1-r0.apk" not available for arch "riscv64"`)

		_, _, err = NewPkgResolver(ctx, x86Idx).GetPackagesWithDependencies(ctx, []string{"no-arm"}, allArchs)
		require.ErrorContains(t, err, `package "no-arm-1-r0.apk" not available for arch "aarch64"`)

		pkgs, _, err := byArch["x86_64"].Clone().GetPackagesWithDependenciesByArch(ctx, []string{"common"}, byArch)
		require.NoError(t, err)
		require.Len(t, pkgs, 1)
		require.Equal(t, "common-1-r0", pkgKey(pkgs[0].Package))
	}
}

func TestCrossArchByArchWithExtendFilteredRanked(t *testing.T) {
	ctx := t.Context()

	t.Run("Extend adds package across arches", func(t *testing.T) {
		baseX86 := BuildPkgResolver(ctx, []NamedIndex{filterTestIndex([]*Package{
			{Name: "foo", Version: "1-r0"},
		})})
		baseArm := BuildPkgResolver(ctx, []NamedIndex{filterTestIndex([]*Package{
			{Name: "foo", Version: "1-r0"},
		})})

		// Extending only x86_64 must disqualify the new version.
		extX86 := baseX86.Extend(ctx, filterTestIndex([]*Package{{Name: "foo", Version: "2-r0"}}))
		byArch := map[string]*PkgResolver{"x86_64": extX86, "aarch64": baseArm}
		pkgs, _, err := extX86.Clone().GetPackagesWithDependenciesByArch(ctx, []string{"foo"}, byArch)
		require.NoError(t, err)
		require.Equal(t, "foo-1-r0", pkgKey(pkgs[0].Package))

		// Extending both arches makes 2-r0 available.
		extArm := baseArm.Extend(ctx, filterTestIndex([]*Package{{Name: "foo", Version: "2-r0"}}))
		byArchBoth := map[string]*PkgResolver{"x86_64": extX86, "aarch64": extArm}
		pkgs, _, err = extX86.Clone().GetPackagesWithDependenciesByArch(ctx, []string{"foo"}, byArchBoth)
		require.NoError(t, err)
		require.Equal(t, "foo-2-r0", pkgKey(pkgs[0].Package))

		// Filtered out on extended aarch64 disqualifies 2-r0 again.
		byArchFiltered := map[string]*PkgResolver{
			"x86_64":  extX86,
			"aarch64": extArm.Filtered(func(rp *RepositoryPackage) bool { return rp.Version != "2-r0" }),
		}
		pkgs, _, err = extX86.Clone().GetPackagesWithDependenciesByArch(ctx, []string{"foo"}, byArchFiltered)
		require.NoError(t, err)
		require.Equal(t, "foo-1-r0", pkgKey(pkgs[0].Package))
	})

	t.Run("Ranked tie-break with cross-arch disqualification", func(t *testing.T) {
		dupA := &Package{Name: "foo", Version: "1-r0", Checksum: []byte("a")}
		dupB := &Package{Name: "foo", Version: "1-r0", Checksum: []byte("b")}
		x86Only := &Package{Name: "foo", Version: "2-r0", Checksum: []byte("c")}

		rX86 := BuildPkgResolver(ctx, []NamedIndex{filterTestIndex([]*Package{dupA, dupB, x86Only})}).
			Ranked(func(rp *RepositoryPackage) uint64 {
				if rp.Package == dupB {
					return 0
				}
				return 1
			})
		rArm := BuildPkgResolver(ctx, []NamedIndex{filterTestIndex([]*Package{dupA, dupB})}).
			Filtered(func(rp *RepositoryPackage) bool {
				// Reject the first duplicate on aarch64; the second keeps 1-r0 available.
				return rp.Package != dupA
			})

		byArch := map[string]*PkgResolver{"x86_64": rX86, "aarch64": rArm}
		pkgs, _, err := rX86.Clone().GetPackagesWithDependenciesByArch(ctx, []string{"foo"}, byArch)
		require.NoError(t, err)
		require.Len(t, pkgs, 1)
		require.Equal(t, "foo-1-r0", pkgKey(pkgs[0].Package))
		require.Equal(t, []byte("b"), pkgs[0].Checksum)
	})
}

func TestCrossArchConcurrentRace(t *testing.T) {
	ctx := t.Context()
	all := loadTestIndex(t, "testdata/alpine-317/APKINDEX.tar.gz")
	world := []string{"busybox", "ca-certificates", "curl"}

	// Create two distinct arch package lists with arch-only extras.
	x86Pkgs := append(slices.Clone(all), &Package{Name: "only-x86", Version: "1-r0"})
	armPkgs := append(slices.Clone(all), &Package{Name: "only-arm", Version: "1-r0"})

	x86Idx := []NamedIndex{filterTestIndex(x86Pkgs)}
	armIdx := []NamedIndex{filterTestIndex(armPkgs)}
	allArchs := map[string][]NamedIndex{"x86_64": x86Idx, "aarch64": armIdx}

	// Expected baseline result.
	wantPkgs, _, err := NewPkgResolver(ctx, x86Idx).GetPackagesWithDependencies(ctx, world, allArchs)
	require.NoError(t, err)
	want := make([]string, len(wantPkgs))
	for i, p := range wantPkgs {
		want[i] = pkgKey(p.Package)
	}

	// 1. Concurrent GetPackagesWithDependencies sharing globalResolverCache.
	var wg sync.WaitGroup
	for i := range 8 {
		arch := "x86_64"
		idxs := x86Idx
		if i%2 == 1 {
			arch = "aarch64"
			idxs = armIdx
		}
		wg.Go(func() {
			for range 10 {
				pkgs, _, err := NewPkgResolver(ctx, idxs).GetPackagesWithDependencies(ctx, world, allArchs)
				if err != nil {
					t.Errorf("%s: unexpected error: %v", arch, err)
					return
				}
				got := make([]string, len(pkgs))
				for j, p := range pkgs {
					got[j] = pkgKey(p.Package)
				}
				if !slices.Equal(want, got) {
					t.Errorf("%s: got %v, want %v", arch, got, want)
					return
				}
			}
		})
	}
	wg.Wait()

	// 2. Concurrent GetPackagesWithDependenciesByArch sharing a single byArch map
	// of Filtered + Ranked resolvers, both directly on each arch's resolver and
	// via Clone().
	filter := func(rp *RepositoryPackage) bool { return rp.Name != "only-x86" }
	rank := func(rp *RepositoryPackage) uint64 { return uint64(len(rp.Name)) }
	rX86 := BuildPkgResolver(ctx, x86Idx).Filtered(filter).Ranked(rank)
	rArm := BuildPkgResolver(ctx, armIdx).Filtered(filter).Ranked(rank)
	byArch := map[string]*PkgResolver{"x86_64": rX86, "aarch64": rArm}

	// Direct concurrent solves on distinct arch resolvers in the same byArch.
	var directWG sync.WaitGroup
	for _, arch := range []string{"x86_64", "aarch64"} {
		directWG.Go(func() {
			pkgs, _, err := byArch[arch].GetPackagesWithDependenciesByArch(ctx, world, byArch)
			if err != nil {
				t.Errorf("direct %s: %v", arch, err)
				return
			}
			got := make([]string, len(pkgs))
			for j, p := range pkgs {
				got[j] = pkgKey(p.Package)
			}
			if !slices.Equal(want, got) {
				t.Errorf("direct %s: got %v, want %v", arch, got, want)
			}
		})
	}
	directWG.Wait()

	// Many concurrent cloned solves sharing the same byArch.
	var cloneWG sync.WaitGroup
	for i := range 8 {
		arch := "x86_64"
		if i%2 == 1 {
			arch = "aarch64"
		}
		cloneWG.Go(func() {
			for range 10 {
				pkgs, _, err := byArch[arch].Clone().GetPackagesWithDependenciesByArch(ctx, world, byArch)
				if err != nil {
					t.Errorf("clone %s: %v", arch, err)
					return
				}
				got := make([]string, len(pkgs))
				for j, p := range pkgs {
					got[j] = pkgKey(p.Package)
				}
				if !slices.Equal(want, got) {
					t.Errorf("clone %s: got %v, want %v", arch, got, want)
					return
				}
			}
		})
	}
	cloneWG.Wait()
}

func loadBenchPackages(b *testing.B, path string) []*Package {
	b.Helper()
	f, err := os.Open(path)
	if err != nil {
		b.Fatal(err)
	}
	defer f.Close()
	idx, err := IndexFromArchive(f)
	if err != nil {
		b.Fatal(err)
	}
	return idx.Packages
}

func makeBenchArchPackages(b *testing.B) (x86Pkgs, armPkgs []*Package, world []string) {
	b.Helper()
	all := loadBenchPackages(b, "testdata/alpine-317/APKINDEX.tar.gz")
	world = []string{"busybox", "ca-certificates", "curl"}

	armPkgs = make([]*Package, 0, len(all))
	for i, pkg := range all {
		if i%10 == 0 && len(pkg.Name) > 4 && pkg.Name[len(pkg.Name)-4:] == "-doc" {
			continue
		}
		armPkgs = append(armPkgs, pkg)
	}
	x86Only := make([]*Package, len(all), len(all)+500)
	copy(x86Only, all)
	for i := range 500 {
		x86Only = append(x86Only, &Package{
			Name:    fmt.Sprintf("x86-only-%d", i),
			Version: "1.0.0-r0",
		})
	}
	return x86Only, armPkgs, world
}

func BenchmarkMultiArchSolveByArch(b *testing.B) {
	ctx := b.Context()
	x86Pkgs, armPkgs, world := makeBenchArchPackages(b)

	x86Idx := []NamedIndex{filterTestIndex(x86Pkgs)}
	armIdx := []NamedIndex{filterTestIndex(armPkgs)}
	rX86 := BuildPkgResolver(ctx, x86Idx)
	rArm := BuildPkgResolver(ctx, armIdx)
	byArch := map[string]*PkgResolver{
		"x86_64":  rX86,
		"aarch64": rArm,
	}

	if _, _, err := rX86.Clone().GetPackagesWithDependenciesByArch(ctx, world, byArch); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, _, err := rX86.Clone().GetPackagesWithDependenciesByArch(ctx, world, byArch); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMultiArchSolveCold(b *testing.B) {
	ctx := b.Context()
	x86Pkgs, armPkgs, world := makeBenchArchPackages(b)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		x86Idx := []NamedIndex{filterTestIndex(x86Pkgs)}
		armIdx := []NamedIndex{filterTestIndex(armPkgs)}
		allArchs := map[string][]NamedIndex{
			"x86_64":  x86Idx,
			"aarch64": armIdx,
		}
		r := NewPkgResolver(ctx, x86Idx)
		if _, _, err := r.GetPackagesWithDependencies(ctx, world, allArchs); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMultiArchSolveWarm(b *testing.B) {
	ctx := b.Context()
	x86Pkgs, armPkgs, world := makeBenchArchPackages(b)

	x86Idx := []NamedIndex{filterTestIndex(x86Pkgs)}
	armIdx := []NamedIndex{filterTestIndex(armPkgs)}
	allArchs := map[string][]NamedIndex{
		"x86_64":  x86Idx,
		"aarch64": armIdx,
	}

	if _, _, err := NewPkgResolver(ctx, x86Idx).GetPackagesWithDependencies(ctx, world, allArchs); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		r := NewPkgResolver(ctx, x86Idx)
		if _, _, err := r.GetPackagesWithDependencies(ctx, world, allArchs); err != nil {
			b.Fatal(err)
		}
	}
}
