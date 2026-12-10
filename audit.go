// Run from a GUAC checkout: go run /path/to/audit.go /path/to/inputs
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	cdx "github.com/CycloneDX/cyclonedx-go"
	model "github.com/guacsec/guac/pkg/assembler/clients/generated"
	"github.com/guacsec/guac/pkg/assembler/helpers"
	"github.com/guacsec/guac/pkg/handler/processor"
	"github.com/guacsec/guac/pkg/ingestor/parser/cyclonedx"
	"github.com/guacsec/guac/pkg/logging"
)

type npmNode struct {
	Version      string
	Dependencies map[string]npmNode
}

type counts struct {
	Direct     []string `json:"direct"`
	Transitive []string `json:"transitive"`
	Unknown    []string `json:"unknown"`
}

type result struct {
	Root      string `json:"root"`
	NPM       counts `json:"npm"`
	SyftGraph counts `json:"syft_graph"`
	Directory counts `json:"guac_directory_root"`
	RootFirst counts `json:"guac_root_first"`
	RootLast  counts `json:"guac_root_last"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go run audit.go /path/to/inputs")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(inputDir string) error {
	ctx := logging.WithLogger(context.Background())
	dirs, err := os.ReadDir(inputDir)
	if err != nil {
		return err
	}
	var results []result
	for _, dir := range dirs {
		if !dir.IsDir() {
			continue
		}
		sample, err := audit(ctx, filepath.Join(inputDir, dir.Name()), dir.Name())
		if err != nil {
			return fmt.Errorf("%s: %w", dir.Name(), err)
		}
		results = append(results, sample)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(results)
}

func audit(ctx context.Context, input, name string) (result, error) {
	var tree npmNode
	if err := readJSON(filepath.Join(input, "npm-tree.json"), &tree); err != nil {
		return result{}, err
	}
	root, exists := tree.Dependencies[name]
	if !exists || root.Version == "" {
		return result{}, fmt.Errorf("npm tree has no resolved root")
	}
	rootKey := name + "@" + root.Version
	depths := map[string]int{}
	if err := npmDepths(root, 0, depths); err != nil {
		return result{}, err
	}

	var bom cdx.BOM
	if err := readJSON(filepath.Join(input, "syft.cdx.json"), &bom); err != nil {
		return result{}, err
	}
	if bom.Metadata == nil || bom.Components == nil || bom.Dependencies == nil || len(*bom.Dependencies) == 0 {
		return result{}, fmt.Errorf("Syft BOM has no metadata, components, or dependency entries")
	}
	var packages []cdx.Component
	packageByRef := make(map[string]string)
	var focus *cdx.Component
	for _, component := range *bom.Components {
		if component.PackageURL != "" {
			pkg, err := helpers.PurlToPkg(component.PackageURL)
			if err != nil {
				return result{}, err
			}
			packageByRef[component.BOMRef] = npmCoordinate(pkg)
		}
		if packageByRef[component.BOMRef] == rootKey {
			if focus != nil {
				return result{}, fmt.Errorf("Syft BOM has multiple matches for %s", rootKey)
			}
			focus = &component
		} else {
			packages = append(packages, component)
		}
	}
	if focus == nil {
		return result{}, fmt.Errorf("Syft BOM has no component for %s", rootKey)
	}
	directory, err := guacDepths(ctx, bom, "")
	if err != nil {
		return result{}, err
	}
	entries := slices.Clone(*bom.Dependencies)
	slices.SortStableFunc(entries, func(a, b cdx.Dependency) int {
		switch {
		case a.Ref == b.Ref:
			return 0
		case a.Ref == focus.BOMRef:
			return -1
		case b.Ref == focus.BOMRef:
			return 1
		default:
			return 0
		}
	})
	if entries[0].Ref != focus.BOMRef {
		return result{}, fmt.Errorf("Syft BOM has no dependency entry for %s", rootKey)
	}
	syft := graphDepths(focus.BOMRef, entries, packageByRef)
	bom.Metadata.Component = focus
	bom.Components = &packages
	bom.Dependencies = &entries
	first, err := guacDepths(ctx, bom, rootKey)
	if err != nil {
		return result{}, err
	}
	slices.Reverse(entries)
	last, err := guacDepths(ctx, bom, rootKey)
	if err != nil {
		return result{}, err
	}
	delete(depths, rootKey)
	return result{Root: rootKey, NPM: classify(depths), SyftGraph: classify(syft),
		Directory: classify(directory), RootFirst: classify(first), RootLast: classify(last)}, nil
}

func npmDepths(node npmNode, depth int, seen map[string]int) error {
	for name, child := range node.Dependencies {
		if child.Version == "" {
			return fmt.Errorf("npm tree contains unresolved package %s", name)
		}
		record(seen, name+"@"+child.Version, depth+1)
		if err := npmDepths(child, depth+1, seen); err != nil {
			return err
		}
	}
	return nil
}

func graphDepths(root string, entries []cdx.Dependency, packages map[string]string) map[string]int {
	adjacency := make(map[string][]string)
	for _, entry := range entries {
		if entry.Dependencies != nil {
			adjacency[entry.Ref] = append(adjacency[entry.Ref], (*entry.Dependencies)...)
		}
	}
	queue := []string{root}
	refDepth := map[string]int{root: 0}
	pkgDepth := map[string]int{}
	for i := 0; i < len(queue); i++ {
		for _, child := range adjacency[queue[i]] {
			if _, seen := refDepth[child]; seen || packages[child] == "" {
				continue
			}
			refDepth[child] = refDepth[queue[i]] + 1
			record(pkgDepth, packages[child], refDepth[child])
			queue = append(queue, child)
		}
	}
	delete(pkgDepth, packages[root])
	return pkgDepth
}

func guacDepths(ctx context.Context, bom cdx.BOM, root string) (map[string]int, error) {
	blob, err := json.Marshal(bom)
	if err != nil {
		return nil, err
	}
	parser := cyclonedx.NewCycloneDXParser()
	if err := parser.Parse(ctx, &processor.Document{
		Blob: blob, Format: processor.FormatJSON, Type: processor.DocumentCycloneDX,
	}); err != nil {
		return nil, err
	}
	preds := parser.GetPredicates(ctx)
	var subject *model.PkgInputSpec
	if root == "" {
		if len(preds.HasSBOM) != 1 || preds.HasSBOM[0].Pkg == nil {
			return nil, fmt.Errorf("expected one directory package subject")
		}
		subject = preds.HasSBOM[0].Pkg
	}
	depths := map[string]int{}
	for _, edge := range preds.IsDependency {
		if subject != nil {
			if helpers.PkgInputSpecToPurl(edge.Pkg) != helpers.PkgInputSpecToPurl(subject) {
				continue
			}
		} else if npmCoordinate(edge.Pkg) != root {
			continue
		}
		pkg := npmCoordinate(edge.DepPkg)
		if pkg == "" || pkg == root {
			continue
		}
		switch edge.IsDependency.DependencyType {
		case model.DependencyTypeDirect:
			record(depths, pkg, 1)
		case model.DependencyTypeIndirect:
			record(depths, pkg, 2)
		case model.DependencyTypeUnknown:
			record(depths, pkg, 0)
		}
	}
	return depths, nil
}

func npmCoordinate(pkg *model.PkgInputSpec) string {
	if pkg.Type != "npm" || pkg.Version == nil || *pkg.Version == "" {
		return ""
	}
	name := pkg.Name
	if pkg.Namespace != nil && *pkg.Namespace != "" {
		name = *pkg.Namespace + "/" + name
	}
	return name + "@" + *pkg.Version
}

func record(depths map[string]int, name string, depth int) {
	old, exists := depths[name]
	if !exists || (depth > 0 && (old == 0 || depth < old)) {
		depths[name] = depth
	}
}

func classify(depths map[string]int) counts {
	result := counts{Direct: []string{}, Transitive: []string{}, Unknown: []string{}}
	for name, depth := range depths {
		switch depth {
		case 0:
			result.Unknown = append(result.Unknown, name)
		case 1:
			result.Direct = append(result.Direct, name)
		default:
			result.Transitive = append(result.Transitive, name)
		}
	}
	for _, list := range [][]string{result.Direct, result.Transitive, result.Unknown} {
		slices.Sort(list)
	}
	return result
}

func readJSON(path string, val any) error {
	blob, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(blob, val)
}
