// Copyright 2026 The A3 Authors. SPDX-License-Identifier: Apache-2.0

package a3

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestVectors runs every published vector: valid ones must verify at their
// stated level, invalid ones must fail naming the stated problem.
func TestVectors(t *testing.T) {
	dirs, err := os.ReadDir("vectors")
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) < 10 {
		t.Fatalf("only %d vectors", len(dirs))
	}
	for _, d := range dirs {
		t.Run(d.Name(), func(t *testing.T) {
			var exp Expected
			if err := readJSON(filepath.Join("vectors", d.Name(), "expected.json"), &exp); err != nil {
				t.Fatal(err)
			}
			r := VerifyBundle(filepath.Join("vectors", d.Name(), "bundle"), Options{})
			if r.Valid != exp.Valid {
				t.Fatalf("valid=%v, want %v; failures: %v", r.Valid, exp.Valid, r.Failures)
			}
			if exp.Valid && r.Level != exp.Level {
				t.Fatalf("level %s, want %s (%v %v)", r.Level, exp.Level, r.Level2No, r.Level3No)
			}
			if !exp.Valid && !strings.Contains(strings.Join(r.Failures, "\n"), exp.FailureHas) {
				t.Fatalf("failures do not mention %q: %v", exp.FailureHas, r.Failures)
			}
		})
	}
}

// TestVectorsReproducible: regenerating gives byte-identical vectors.
func TestVectorsReproducible(t *testing.T) {
	tmp := t.TempDir()
	if err := GenerateVectors(tmp); err != nil {
		t.Fatal(err)
	}
	_ = filepath.Walk(tmp, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(tmp, p)
		a, _ := os.ReadFile(p)
		b, err := os.ReadFile(filepath.Join("vectors", rel))
		if err != nil || string(a) != string(b) {
			t.Errorf("%s differs from the published vector", rel)
		}
		return nil
	})
}

func TestCanonical(t *testing.T) {
	for in, want := range map[string]string{
		`{"b":1,"a":"x"}`:                `{"a":"x","b":1}`,
		`{"s":"<&>\u2028é\n"}`:           "{\"s\":\"<&>\u2028é\\n\"}",
		`[true,null,{"\u20ac":1,"$":2}]`: `[true,null,{"$":2,"€":1}]`,
	} {
		got, err := Canonical([]byte(in))
		if err != nil || string(got) != want {
			t.Errorf("Canonical(%s) = %s, %v; want %s", in, got, err, want)
		}
	}
	if _, err := Canonical([]byte(`{"n":1.5}`)); err == nil {
		t.Error("fractions must be refused")
	}
}
