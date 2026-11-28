//go:build !linux || (!amd64 && !arm64)

package probe

import "context"

func dialR3(context.Context,r3Cell)r3DialResult{return r3DialResult{status:"unsupported_platform"}}
