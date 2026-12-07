//go:build tools

// gomobile binds this module by compiling golang.org/x/mobile/bind in the
// module's own build graph. Keep the dependency explicit without linking it
// into the iOS binary: the tools tag is never set for device builds.
package mobile

import _ "golang.org/x/mobile/bind"
