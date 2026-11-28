package doctor

import (
 "errors"
 "path/filepath"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
)

func TestDiagnosticFileScopeExactPaths(t *testing.T){
 for _,p:=range []string{inventory.VPNDirectorPrimary,inventory.VPNDirectorFallback}{
  if limit,virtual:=diagnosticFileScope(p);limit!=directorReadLimit||virtual{t.Fatal("director scope",p,limit,virtual)}
 }
 for _,name:=range hookNames{
  if limit,virtual:=diagnosticFileScope(filepath.Join(DefaultPaths().Hooks,name));limit!=hookReadLimit||virtual{t.Fatal("hook scope",name,limit,virtual)}
 }
 if limit,virtual:=diagnosticFileScope("/proc/sys/kernel/random/boot_id");limit!=bootReadLimit||!virtual{t.Fatal("boot scope",limit,virtual)}
 for _,p:=range []string{"","/etc/passwd","/proc/self/environ","/jffs/scripts/../scripts/firewall-start","/jffs/scripts/firewall-start.bak","/jffs/scripts/custom","/tmp/nexus/committed.json","/tmp/nexus/transaction.json"}{
  if limit,virtual:=diagnosticFileScope(p);limit!=0||virtual{t.Fatal("unexpected scope",p,limit,virtual)}
  raw,e:=(DiagnosticFiles{}).ReadFile(p)
  if raw!=nil||!errors.Is(e,errDiagnosticFileScope){t.Fatal("unexpected file admission",p,e)}
 }
}
