// Copyright 2026 The A3 Authors. SPDX-License-Identifier: Apache-2.0

// Command a3 verifies A3 bundles offline.
//
//	a3 verify [--pin KEYID] [--json] BUNDLE_DIR|BUNDLE.tar
//	a3 vectors OUT_DIR      regenerate the conformance vectors
package main

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	a3 "github.com/kosa8ai/a3"
)

var exit int

func main() {
	defer func() { os.Exit(exit) }()
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "verify":
		fs := flag.NewFlagSet("verify", flag.ExitOnError)
		pin := fs.String("pin", "", "require the bundle to be signed by this Ed25519 key id")
		asJSON := fs.Bool("json", false, "print the full report as JSON")
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() != 1 {
			usage()
		}
		dir := fs.Arg(0)
		if strings.HasSuffix(dir, ".tar") {
			d, cleanup, err := untar(dir)
			if err != nil {
				fmt.Fprintln(os.Stderr, "a3:", err)
				os.Exit(1)
			}
			defer cleanup()
			dir = d
		}
		r := a3.VerifyBundle(dir, a3.Options{PinSigner: *pin})
		if *asJSON {
			b, _ := json.MarshalIndent(r, "", "  ")
			fmt.Println(string(b))
		} else {
			print(r)
		}
		if !r.Valid {
			exit = 1
		}
	case "vectors":
		if len(os.Args) != 3 {
			usage()
		}
		if err := a3.GenerateVectors(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, "a3:", err)
			os.Exit(1)
		}
	default:
		usage()
	}
}

func print(r *a3.Report) {
	if r.Valid {
		fmt.Printf("VALID  %s  %d records, signed by %s\n", r.Level, r.Records, r.Signer)
		fmt.Printf("       Ed25519 %s\n       ML-DSA-65 %s\n", r.SignerID, r.PQKeyID)
	} else {
		fmt.Println("INVALID")
	}
	for _, c := range r.Checked {
		fmt.Println("  ok   ", c)
	}
	for _, n := range r.Notes {
		fmt.Println("  note ", n)
	}
	for _, n := range r.Level2No {
		fmt.Println("  not A3-2:", n)
	}
	for _, n := range r.Level3No {
		fmt.Println("  not A3-3:", n)
	}
	for _, f := range r.Failures {
		fmt.Println("  FAIL ", f)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: a3 verify [--pin KEYID] [--json] BUNDLE_DIR | a3 vectors OUT_DIR")
	os.Exit(2)
}

// untar extracts a bundle tar (one top-level directory, regular files only)
// into a temporary directory and returns the bundle's path in it.
func untar(path string) (string, func(), error) {
	f, err := os.Open(path)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	tmp, err := os.MkdirTemp("", "a3-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { os.RemoveAll(tmp) }
	top := ""
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			cleanup()
			return "", nil, err
		}
		// Directories, and the AppleDouble "._" files macOS tar adds for
		// extended attributes, are not part of the bundle.
		if h.Typeflag == tar.TypeDir || strings.HasPrefix(filepath.Base(h.Name), "._") {
			continue
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
			cleanup()
			return "", nil, fmt.Errorf("%s: only regular files belong in a bundle tar", h.Name)
		}
		name := filepath.Clean(filepath.FromSlash(h.Name))
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, ".."+string(filepath.Separator)) {
			cleanup()
			return "", nil, fmt.Errorf("%s: path leaves the bundle", h.Name)
		}
		first := strings.SplitN(filepath.ToSlash(name), "/", 2)[0]
		if top == "" {
			top = first
		} else if first != top {
			cleanup()
			return "", nil, fmt.Errorf("the tar holds more than one top-level directory")
		}
		dst := filepath.Join(tmp, name)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			cleanup()
			return "", nil, err
		}
		out, err := os.Create(dst)
		if err != nil {
			cleanup()
			return "", nil, err
		}
		if _, err := io.Copy(out, io.LimitReader(tr, 1<<30)); err != nil {
			out.Close()
			cleanup()
			return "", nil, err
		}
		out.Close()
	}
	if top == "" {
		cleanup()
		return "", nil, fmt.Errorf("the tar is empty")
	}
	return filepath.Join(tmp, top), cleanup, nil
}
