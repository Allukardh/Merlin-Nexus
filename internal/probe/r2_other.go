//go:build !linux || (!amd64 && !arm64)

package probe
import "context"
func dialR2(context.Context)(bool,string){return false,"unsupported_platform"}
