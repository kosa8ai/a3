// Copyright 2026 The A3 Authors. SPDX-License-Identifier: Apache-2.0

// Command a3 verifies A3 bundles offline.
//
//	a3 verify [--pin KEYID] [--json] BUNDLE_DIR
//	a3 vectors OUT_DIR      regenerate the conformance vectors
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	a3 "github.com/kosa8ai/a3"
)

func main() {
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
		r := a3.VerifyBundle(fs.Arg(0), a3.Options{PinSigner: *pin})
		if *asJSON {
			b, _ := json.MarshalIndent(r, "", "  ")
			fmt.Println(string(b))
		} else {
			print(r)
		}
		if !r.Valid {
			os.Exit(1)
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
