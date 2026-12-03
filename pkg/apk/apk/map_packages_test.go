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
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

type mismatchCountIndex struct {
	name  string
	pkgs  []*RepositoryPackage
	count int
}

func (m *mismatchCountIndex) Name() string                   { return m.name }
func (m *mismatchCountIndex) Packages() []*RepositoryPackage { return m.pkgs }
func (m *mismatchCountIndex) Source() string                 { return "mismatch" }
func (m *mismatchCountIndex) Count() int                     { return m.count }

func TestMapPackagesEmpty(t *testing.T) {
	for _, tc := range []struct {
		name    string
		indexes []NamedIndex
	}{
		{name: "nil", indexes: nil},
		{name: "empty slice", indexes: []NamedIndex{}},
		{name: "empty index", indexes: []NamedIndex{filterTestIndex(nil)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nameMap, installIfMap := mapPackages(tc.indexes)
			require.NotNil(t, nameMap)
			require.NotNil(t, installIfMap)
			require.Empty(t, nameMap)
			require.Empty(t, installIfMap)
		})
	}
}

func TestMapPackagesMultiVersionProvidesAndInstallIf(t *testing.T) {
	repo1 := &Repository{URI: "https://example.com/repo1/x86_64"}
	repo2 := &Repository{URI: "https://example.com/repo2/x86_64"}

	idx1 := NewNamedRepositoryWithIndex("pin1", repo1.WithIndex(&APKIndex{
		Packages: []*Package{
			{
				Name:     "foo",
				Version:  "1.0-r0",
				Provides: []string{"cmd:foo=1.0-r0", "virtual-shared", "foo=1.0-r0"},
			},
			{
				Name:      "foo-extras",
				Version:   "1.0-r0",
				InstallIf: []string{"foo", "bar=1.0-r0"},
				Provides:  []string{"so:libfoo.so.1=1.0-r0"},
			},
			{
				Name:     "bar",
				Version:  "1.0-r0",
				Provides: []string{"foo=1.0-r0", "virtual-shared"},
			},
		},
	}))
	idx2 := NewNamedRepositoryWithIndex("pin2", repo2.WithIndex(&APKIndex{
		Packages: []*Package{
			{
				Name:     "foo",
				Version:  "2.0-r0",
				Provides: []string{"cmd:foo=2.0-r0"},
			},
			{
				Name:      "foo-extras",
				Version:   "2.0-r0",
				InstallIf: []string{"foo"},
			},
		},
	}))

	nameMap, installIfMap := mapPackages([]NamedIndex{idx1, idx2})

	// Direct-named "foo" entries come first in index order, followed by providers of "foo".
	fooEntries := nameMap["foo"]
	require.Len(t, fooEntries, 4)
	require.Equal(t, "foo", fooEntries[0].Name)
	require.Equal(t, "1.0-r0", fooEntries[0].Version)
	require.Equal(t, "pin1", fooEntries[0].pinnedName)
	require.Equal(t, "foo", fooEntries[1].Name)
	require.Equal(t, "2.0-r0", fooEntries[1].Version)
	require.Equal(t, "pin2", fooEntries[1].pinnedName)
	// Providers of "foo": foo-1.0-r0 (self-provide) and bar-1.0-r0.
	require.Equal(t, "foo", fooEntries[2].Name)
	require.Equal(t, "1.0-r0", fooEntries[2].Version)
	require.Equal(t, "bar", fooEntries[3].Name)
	require.Equal(t, "1.0-r0", fooEntries[3].Version)

	// Shared provide preserves index order and pins.
	shared := nameMap["virtual-shared"]
	require.Len(t, shared, 2)
	require.Equal(t, "foo", shared[0].Name)
	require.Equal(t, "bar", shared[1].Name)

	// Provides with versioned soname and cmd.
	require.Len(t, nameMap["cmd:foo"], 2)
	require.Len(t, nameMap["so:libfoo.so.1"], 1)
	require.Equal(t, "foo-extras", nameMap["so:libfoo.so.1"][0].Name)

	// installIfMap preserves index order and pins.
	installFoo := installIfMap["foo"]
	require.Len(t, installFoo, 2)
	require.Equal(t, "1.0-r0", installFoo[0].Version)
	require.Equal(t, "pin1", installFoo[0].pinnedName)
	require.Equal(t, "2.0-r0", installFoo[1].Version)
	require.Equal(t, "pin2", installFoo[1].pinnedName)

	installBar := installIfMap["bar=1.0-r0"]
	require.Len(t, installBar, 1)
	require.Equal(t, "foo-extras", installBar[0].Name)

	// Every slice in both maps must be capped to its length so appends cannot
	// clobber adjacent slices in the shared backing array.
	for k, s := range nameMap {
		require.Equal(t, len(s), cap(s), "nameMap[%q] has spare capacity", k)
	}
	for k, s := range installIfMap {
		require.Equal(t, len(s), cap(s), "installIfMap[%q] has spare capacity", k)
	}
}

func TestMapPackagesSlabNoAliasing(t *testing.T) {
	ctx := t.Context()
	idx := filterTestIndex([]*Package{
		{Name: "alpha", Version: "1-r0", Provides: []string{"virt-a=1-r0"}},
		{Name: "alpha", Version: "2-r0", Provides: []string{"virt-a=2-r0"}},
		{Name: "beta", Version: "1-r0", InstallIf: []string{"alpha", "gamma"}},
		{Name: "gamma", Version: "1-r0", InstallIf: []string{"alpha"}},
		{Name: "delta", Version: "1-r0", Provides: []string{"virt-b=1-r0"}},
	})

	base := BuildPkgResolver(ctx, []NamedIndex{idx})

	// Snapshot every slice's contents before mutating/extending.
	wantNames := make(map[string][]*repositoryPackage, len(base.nameMap))
	for k, v := range base.nameMap {
		wantNames[k] = slices.Clone(v)
	}
	wantInstallIf := make(map[string][]*repositoryPackage, len(base.installIfMap))
	for k, v := range base.installIfMap {
		wantInstallIf[k] = slices.Clone(v)
	}

	// Appending directly to any slice from the slab must allocate a fresh
	// backing array and leave all other keys untouched.
	sentinel := &repositoryPackage{RepositoryPackage: NewRepositoryPackage(&Package{Name: "sentinel", Version: "9-r0"}, nil)}
	for k, v := range base.nameMap {
		_ = append(v, sentinel)
		require.Equal(t, wantNames[k], base.nameMap[k], "append to %q mutated itself", k)
	}
	for k, v := range base.installIfMap {
		_ = append(v, sentinel)
		require.Equal(t, wantInstallIf[k], base.installIfMap[k], "append to installIf %q mutated itself", k)
	}
	for k, want := range wantNames {
		require.Equal(t, want, base.nameMap[k], "slab append clobbered nameMap[%q]", k)
	}
	for k, want := range wantInstallIf {
		require.Equal(t, want, base.installIfMap[k], "slab append clobbered installIfMap[%q]", k)
	}

	// Extend, Filtered, and Ranked must not alias or mutate the base resolver.
	ext1 := base.Extend(ctx, filterTestIndex([]*Package{
		{Name: "alpha", Version: "3-r0", Provides: []string{"virt-a=3-r0"}},
		{Name: "eps", Version: "1-r0", InstallIf: []string{"alpha"}},
	}))
	ext2 := base.Extend(ctx, filterTestIndex([]*Package{
		{Name: "alpha", Version: "4-r0", Provides: []string{"virt-a=4-r0"}},
	}))
	filtered := ext1.Filtered(func(rp *RepositoryPackage) bool { return rp.Version != "3-r0" })
	ranked := base.Ranked(func(rp *RepositoryPackage) uint64 {
		if rp.Version == "1-r0" {
			return 1
		}
		return 0
	})

	for k, want := range wantNames {
		require.Equal(t, want, base.nameMap[k], "Extend/Filtered/Ranked mutated base.nameMap[%q]", k)
	}
	for k, want := range wantInstallIf {
		require.Equal(t, want, base.installIfMap[k], "Extend/Filtered/Ranked mutated base.installIfMap[%q]", k)
	}

	gotBase, _, err := resolveForTest(t, base.Clone(), []string{"alpha"})
	require.NoError(t, err)
	require.Contains(t, gotBase[0], "alpha-2-r0 ")

	gotExt1, _, err := resolveForTest(t, ext1.Clone(), []string{"alpha"})
	require.NoError(t, err)
	require.Contains(t, gotExt1[0], "alpha-3-r0 ")

	gotExt2, _, err := resolveForTest(t, ext2.Clone(), []string{"alpha"})
	require.NoError(t, err)
	require.Contains(t, gotExt2[0], "alpha-4-r0 ")

	gotFiltered, _, err := resolveForTest(t, filtered.Clone(), []string{"alpha"})
	require.NoError(t, err)
	require.Contains(t, gotFiltered[0], "alpha-2-r0 ")

	gotRanked, ok := ranked.candidates("alpha")
	require.True(t, ok)
	require.Equal(t, "2-r0", gotRanked[0].Version)
	require.Equal(t, "1-r0", gotRanked[1].Version)
}

func TestMapPackagesCountMismatch(t *testing.T) {
	repo := &Repository{URI: "https://example.com/repo/x86_64"}
	rwi := repo.WithIndex(&APKIndex{
		Packages: []*Package{
			{Name: "a", Version: "1-r0", Provides: []string{"p-a=1-r0"}},
			{Name: "b", Version: "1-r0", InstallIf: []string{"a"}},
			{Name: "a", Version: "2-r0", Provides: []string{"p-a=2-r0"}},
		},
	})
	// Report Count() == 0 even though Packages() returns 3 packages.
	idx := &mismatchCountIndex{name: "custom", pkgs: rwi.Packages(), count: 0}

	nameMap, installIfMap := mapPackages([]NamedIndex{idx})
	require.Len(t, nameMap["a"], 2)
	require.Equal(t, "1-r0", nameMap["a"][0].Version)
	require.Equal(t, "2-r0", nameMap["a"][1].Version)
	require.Equal(t, "custom", nameMap["a"][0].pinnedName)
	require.Len(t, nameMap["p-a"], 2)
	require.Len(t, installIfMap["a"], 1)
	require.Equal(t, "b", installIfMap["a"][0].Name)
}

func makeSyntheticIndexes(uniqueNames, versionsPerName int) []NamedIndex {
	pkgs := make([]*Package, 0, uniqueNames*versionsPerName)
	for i := range uniqueNames {
		name := fmt.Sprintf("pkg-%05d", i)
		cmd := fmt.Sprintf("cmd:%s", name)
		so := fmt.Sprintf("so:lib%s.so.1", name)
		for v := range versionsPerName {
			ver := fmt.Sprintf("1.%d.0-r0", v)
			p := &Package{
				Name:     name,
				Version:  ver,
				Provides: []string{cmd + "=" + ver, so + "=" + ver},
			}
			if i%100 == 0 {
				p.InstallIf = []string{fmt.Sprintf("pkg-%05d", (i+1)%uniqueNames), "base-trigger"}
			}
			pkgs = append(pkgs, p)
		}
	}
	repo := &Repository{URI: "https://example.com/bench/x86_64"}
	return []NamedIndex{NewNamedRepositoryWithIndex("", repo.WithIndex(&APKIndex{Packages: pkgs}))}
}

func BenchmarkMapPackages(b *testing.B) {
	for _, tc := range []struct {
		name            string
		uniqueNames     int
		versionsPerName int
	}{
		{name: "10k_names_10_versions", uniqueNames: 10_000, versionsPerName: 10},
		{name: "2k_names_50_versions", uniqueNames: 2_000, versionsPerName: 50},
	} {
		b.Run(tc.name, func(b *testing.B) {
			indexes := makeSyntheticIndexes(tc.uniqueNames, tc.versionsPerName)
			// Warm parsedConstraints cache so the benchmark measures steady-state mapPackages.
			_, _ = mapPackages(indexes)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				nameMap, installIfMap := mapPackages(indexes)
				if len(nameMap) == 0 || len(installIfMap) == 0 {
					b.Fatal("unexpected empty maps")
				}
			}
		})
	}
}
