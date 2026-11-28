package measureproof

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRuleFileRecovery(t *testing.T) {
	p, _, r := ruleFixture()
	s := ruleFile{t.TempDir()}
	ctx := context.Background()
	if e := os.Chmod(s.dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := stageRules(ctx, p, s, r); e != nil {
		t.Fatal(e)
	}
	pending, e := s.load()
	if e != nil || pending == nil || pending.phase != ruleLookupOwned {
		t.Fatal(pending, e)
	}
	p.fail = deleteLookup
	if e := restoreRules(ctx, p, s, r.boot, r.cell); e == nil {
		t.Fatal("uncertain deletion accepted")
	}
	p.fail = 0
	reopened := ruleFile{s.dir}
	if e := restoreRules(ctx, p, reopened, r.boot, r.cell); e != nil {
		t.Fatal(e)
	}
	if got, e := reopened.load(); e != nil || got != nil || p.shape != shapeBaseline {
		t.Fatal(got, e)
	}
}
func TestRuleFileRejectsInvalid(t *testing.T) {
	_, _, r := ruleFixture()
	s := ruleFile{t.TempDir()}
	if e := os.Chmod(s.dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := s.replace(nil, &r); e != nil {
		t.Fatal(e)
	}
	next := r
	next.phase = ruleLookupOwned
	if s.replace(&r, &next) == nil || s.replace(&r, nil) == nil || s.replace(nil, &r) == nil {
		t.Fatal("invalid journal transition")
	}
	wrong := r
	wrong.boot = "12345678-1234-1234-1234-123456789abd"
	next = wrong
	next.phase = ruleGuardStarted
	if s.replace(&wrong, &next) == nil {
		t.Fatal("foreign previous record accepted")
	}
	for _, raw := range []string{encodeRule(r) + "extra", strings.Replace(encodeRule(r), "\n1\n", "\n01\n", 1), strings.Replace(encodeRule(r), "wgc1", "ppp0", 1), strings.Repeat("x", 513)} {
		if e := os.WriteFile(s.path(), []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := s.load(); e == nil || s.replace(nil, &r) == nil {
			t.Fatal("corrupt journal accepted")
		}
	}
	if e := os.WriteFile(s.path(), []byte(encodeRule(r)), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(s.path(), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := s.load(); e == nil {
		t.Fatal("public journal accepted")
	}
	if e := os.Remove(s.path()); e != nil {
		t.Fatal(e)
	}
	other := filepath.Join(s.dir, "other")
	if e := os.WriteFile(other, []byte(encodeRule(r)), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(other, s.path()); e != nil {
		t.Fatal(e)
	}
	if _, e := s.load(); e == nil || s.replace(nil, &r) == nil {
		t.Fatal("symlink accepted")
	}
	if e := os.Chmod(s.dir, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e := s.load(); e == nil {
		t.Fatal("nonprivate parent accepted")
	}
}
