package doctor

import (
 "errors"
 "path/filepath"

 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// DiagnosticFiles is the fixed native file allowlist used by the
// preview CLI. It is independent of the production file adapter.
type DiagnosticFiles struct{}
const directorReadLimit=2<<20
const hookReadLimit=256<<10
const bootReadLimit=256
var errDiagnosticFileScope=errors.New("native diagnostic file outside read-only scope")

func diagnosticFileScope(path string)(limit int64,virtual bool){
 switch path{
 case inventory.VPNDirectorPrimary,inventory.VPNDirectorFallback:return directorReadLimit,false
 case "/proc/sys/kernel/random/boot_id":return bootReadLimit,true
 }
 for _,name:=range hookNames{
  if path==filepath.Join(DefaultPaths().Hooks,name){return hookReadLimit,false}
 }
 return 0,false
}
func(DiagnosticFiles)ReadFile(path string)([]byte,error){
 limit,virtual:=diagnosticFileScope(path)
 if limit==0{return nil,errDiagnosticFileScope}
 return systemio.ReadStableRegular(path,limit,false,virtual)
}
