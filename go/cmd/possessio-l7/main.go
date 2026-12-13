// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// possessio-l7 renders the layer 7 limits into Envoy configurations and writes the posture runtime layer (S-0029).
//
//	possessio-l7 render  [-write] FILE...                  # check (default) or rewrite the possessio-l7 blocks
//	possessio-l7 runtime -posture normal|paranoia -root DIR [-group G] # write the Envoy disk layer (0750/0640, group G
//	                                                                   # or the root's) and swap DIR/current
//
// The posture comes from the verified signed bundle (BK-O10); this command never reads it from a request.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"possessiosec.com/possessio/go/l7"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	normal, paranoia := l7.Reference(l7.Normal), l7.Reference(l7.Paranoia)
	switch os.Args[1] {
	case "render":
		fs := flag.NewFlagSet("render", flag.ExitOnError)
		write := fs.Bool("write", false, "rewrite the blocks in place instead of checking them")
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() == 0 {
			usage()
		}
		blocks, err := l7.Render(normal, paranoia)
		if err != nil {
			fail(err)
		}
		bad := false
		for _, f := range fs.Args() {
			f = filepath.Clean(f) // the operator's own configuration files
			raw, err := os.ReadFile(f)
			if err != nil {
				fail(err)
			}
			if *write {
				out, err := l7.ReplaceBlocks(string(raw), blocks)
				if err != nil {
					fail(fmt.Errorf("%s: %w", f, err))
				}
				fi, err := os.Stat(f)
				if err != nil {
					fail(err)
				}
				// os.Root: a escrita fica presa à pasta do próprio arquivo lido (gosec G703); mantém o modo dele.
				dir, err := os.OpenRoot(filepath.Dir(f))
				if err != nil {
					fail(err)
				}
				err = dir.WriteFile(filepath.Base(f), []byte(out), fi.Mode().Perm())
				_ = dir.Close()
				if err != nil {
					fail(err)
				}
				continue
			}
			if err := l7.CheckEnvoy(string(raw), normal, paranoia); err != nil {
				fmt.Fprintf(os.Stderr, "%s: %v\n", f, err)
				bad = true
			}
		}
		if bad {
			os.Exit(1)
		}
	case "runtime":
		fs := flag.NewFlagSet("runtime", flag.ExitOnError)
		posture := fs.String("posture", "", "normal or paranoia, from the verified bundle")
		root := fs.String("root", "", "runtime root; Envoy reads <root>/current/envoy")
		group := fs.String("group", "", "group shared with Envoy, name or gid (default: the group of the root, setgid by the installer)")
		_ = fs.Parse(os.Args[2:])
		p, err := l7.ParsePosture(*posture)
		if err != nil || *root == "" {
			usage()
		}
		gid, err := l7.ParseGroup(*group)
		if err != nil {
			fail(err)
		}
		if err := l7.WriteRuntimeWith(*root, p, paranoia, l7.RuntimeOptions{GID: gid}); err != nil {
			fail(err)
		}
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: possessio-l7 render [-write] FILE... | possessio-l7 runtime -posture normal|paranoia -root DIR [-group NAME|GID]")
	os.Exit(2)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "possessio-l7:", err)
	os.Exit(1)
}
