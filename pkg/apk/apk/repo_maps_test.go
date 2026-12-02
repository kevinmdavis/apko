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
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

// flatPackageMaps maps the packages of indexes as one map over all of them,
// the way resolvers did before they shared each index's maps. Providers of
// a name are grouped by package name in map iteration order.
func flatPackageMaps(indexes []NamedIndex) (names, installIf map[string][]*repositoryPackage) {
	names = map[string][]*repositoryPackage{}
	installIf = map[string][]*repositoryPackage{}
	for _, index := range indexes {
		for _, pkg := range index.Packages() {
			names[pkg.Name] = append(names[pkg.Name], &repositoryPackage{RepositoryPackage: pkg, pinnedName: index.Name()})
			for _, dep := range pkg.InstallIf {
				installIf[dep] = append(installIf[dep], &repositoryPackage{RepositoryPackage: pkg, pinnedName: index.Name()})
			}
		}
	}
	var byName [][]*repositoryPackage
	for _, pkgs := range names {
		byName = append(byName, pkgs)
	}
	for _, pkgs := range byName {
		for _, pkg := range pkgs {
			for _, provide := range pkg.Provides {
				name := cachedResolvePackageNameVersionPin(provide).Name
				names[name] = append(names[name], pkg)
			}
		}
	}
	return names, installIf
}

type candidate struct {
	pkg *RepositoryPackage
	pin string
}

func candidatesOf(pkgs []*repositoryPackage) []candidate {
	out := make([]candidate, len(pkgs))
	for i, pkg := range pkgs {
		out[i] = candidate{pkg.RepositoryPackage, pkg.pinnedName}
	}
	return out
}

// requireSameCandidates checks that got lists the candidates of want for
// name in the same order, except that providers, grouped by package name,
// may come in another order of groups, as flatPackageMaps' order of groups
// depends on map iteration. Both start with the named packages called name.
func requireSameCandidates(t *testing.T, name string, named int, want, got []*repositoryPackage) {
	t.Helper()
	split := func(pkgs []*repositoryPackage) ([]candidate, map[string][]candidate) {
		require.GreaterOrEqual(t, len(pkgs), named, name)
		groups := map[string][]candidate{}
		for i, pkg := range pkgs[named:] {
			if i > 0 && pkgs[named+i-1].Name != pkg.Name {
				require.NotContains(t, groups, pkg.Name, "%s: providers named %s are not adjacent", name, pkg.Name)
			}
			groups[pkg.Name] = append(groups[pkg.Name], candidate{pkg.RepositoryPackage, pkg.pinnedName})
		}
		return candidatesOf(pkgs[:named]), groups
	}
	wantNamed, wantGroups := split(want)
	gotNamed, gotGroups := split(got)
	require.Equal(t, wantNamed, gotNamed, name)
	require.Equal(t, wantGroups, gotGroups, name)
}

// requireSameMaps checks r's lookups against flatPackageMaps of each set of
// indexes r was built or extended with, in order.
func requireSameMaps(t *testing.T, r *PkgResolver, sets ...[]NamedIndex) {
	t.Helper()
	var nameBlocks []map[string][]*repositoryPackage
	wantInstallIf := map[string][]*repositoryPackage{}
	for _, indexes := range sets {
		names, installIf := flatPackageMaps(indexes)
		nameBlocks = append(nameBlocks, names)
		for dep, pkgs := range installIf {
			wantInstallIf[dep] = append(wantInstallIf[dep], pkgs...)
		}
	}

	allNames := map[string]bool{}
	for _, names := range nameBlocks {
		for name := range names {
			allNames[name] = true
		}
	}
	for name := range allNames {
		got := r.allCandidates(name)
		for b, names := range nameBlocks {
			want := names[name]
			named := 0
			for _, index := range sets[b] {
				for _, pkg := range index.Packages() {
					if pkg.Name == name {
						named++
					}
				}
			}
			require.GreaterOrEqual(t, len(got), len(want), name)
			requireSameCandidates(t, name, named, want, got[:len(want)])
			got = got[len(want):]
		}
		require.Empty(t, got, name)
	}
	for dep, want := range wantInstallIf {
		require.Equal(t, candidatesOf(want), candidatesOf(r.allInstallIf(dep)), dep)
	}
	require.Nil(t, r.allCandidates("no-such-package"))

	var wantPkgs, gotPkgs []*RepositoryPackage
	for _, indexes := range sets {
		for _, index := range indexes {
			wantPkgs = append(wantPkgs, index.Packages()...)
		}
	}
	for pkg := range r.packages {
		gotPkgs = append(gotPkgs, pkg.RepositoryPackage)
	}
	require.ElementsMatch(t, wantPkgs, gotPkgs)
}

// overlapIndex returns a pinned or unpinned index that repeats some of base's
// packages, overrides some at a higher version, and provides names that base
// also provides, including a package that provides its own name.
func overlapIndex(base []*Package, pin string) NamedIndex {
	var pkgs []*Package
	for i, pkg := range base {
		switch i % 40 {
		case 0:
			pkgs = append(pkgs, pkg)
		case 1:
			over := *pkg
			over.Version = "999-r0"
			over.Provides = append(slices.Clone(pkg.Provides), pkg.Name+"=999-r0")
			// Another provider of a name that a package also provides itself.
			pkgs = append(pkgs, &over, &Package{
				Name:     fmt.Sprintf("self-alt-%d", i),
				Version:  "1-r0",
				Provides: []string{pkg.Name + "=998-r0"},
			})
		case 2:
			pkgs = append(pkgs, &Package{
				Name:      fmt.Sprintf("alt-%d", i),
				Version:   "1-r0",
				Provides:  slices.Clone(pkg.Provides),
				InstallIf: slices.Clone(pkg.InstallIf),
			})
		}
	}
	repo := &Repository{URI: "https://example.com/overlay-" + pin + "/x86_64"}
	return NewNamedRepositoryWithIndex(pin, repo.WithIndex(&APKIndex{Packages: pkgs}))
}

// TestSharedMapsMatchFlatMaps checks that resolvers composing each index's
// maps list the same candidates, and resolve the same way, as resolvers
// over one map of all their indexes.
func TestSharedMapsMatchFlatMaps(t *testing.T) {
	ctx := t.Context()
	a := loadTestIndex(t, "testdata/alpine-316/APKINDEX.tar.gz")
	b := loadTestIndex(t, "testdata/alpine-317/APKINDEX.tar.gz")
	idxA, idxB := filterTestIndex(a), filterTestIndex(b)
	over, pinned := overlapIndex(b, ""), overlapIndex(a, "extra")

	combos := [][]NamedIndex{
		{idxA},
		{idxA, idxB},
		{idxB, over},
		{over, idxB},
		{idxA, over, pinned, idxB},
		{idxB, idxB},
	}
	rng := rand.New(rand.NewPCG(5, 6)) //nolint:gosec // deterministic test data
	union := slices.Concat(a, b)
	for i, indexes := range combos {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			wantNames, wantInstallIf := flatPackageMaps(indexes)
			r := BuildPkgResolver(ctx, indexes)
			requireSameMaps(t, r, indexes)

			flat := &PkgResolver{
				indexes:          indexes,
				overlayNames:     wantNames,
				overlayInstallIf: wantInstallIf,
				selected:         map[string]*RepositoryPackage{},
			}
			// Every other world also resolves through a filter.
			keep := func(pkg *RepositoryPackage) bool { return len(pkg.Version)%4 != 0 }
			for w := range 50 {
				r, flat := r, flat
				if w%2 == 1 {
					r, flat = r.Filtered(keep), flat.Filtered(keep)
				}
				var world []string
				for range 1 + rng.IntN(4) {
					world = append(world, union[rng.IntN(len(union))].Name)
				}
				if rng.IntN(4) == 0 {
					world = append(world, "alt-82@extra")
				}
				slices.Sort(world)
				world = slices.Compact(world)

				want, wantConflicts, wantErr := flat.Clone().GetPackagesWithDependencies(ctx, world, nil)
				got, gotConflicts, gotErr := r.Clone().GetPackagesWithDependencies(ctx, world, nil)
				require.Equal(t, wantErr != nil, gotErr != nil, "world %v: want err %v, got err %v", world, wantErr, gotErr)
				// Install-if packages are added in map iteration order, so
				// only the other packages have a fixed order.
				require.ElementsMatch(t, want, got, "world %v", world)
				hasInstallIf := func(pkg *RepositoryPackage) bool { return len(pkg.InstallIf) != 0 }
				require.Equal(t, slices.DeleteFunc(want, hasInstallIf), slices.DeleteFunc(got, hasInstallIf), "world %v", world)
				require.Equal(t, wantConflicts, gotConflicts, "world %v", world)
			}
		})
	}

	// Extend lists p's candidates before those of the added indexes.
	t.Run("extend", func(t *testing.T) {
		base := BuildPkgResolver(ctx, []NamedIndex{idxA, over})
		extended := base.Extend(ctx, pinned, idxB)
		requireSameMaps(t, extended, []NamedIndex{idxA, over}, []NamedIndex{pinned, idxB})
		requireSameMaps(t, extended.Extend(ctx, idxA), []NamedIndex{idxA, over}, []NamedIndex{pinned, idxB}, []NamedIndex{idxA})
		requireSameMaps(t, base, []NamedIndex{idxA, over})
	})
}
