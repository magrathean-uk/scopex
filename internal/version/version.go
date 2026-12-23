// Package version names the build of a running program.
package version

import "runtime/debug"

// linked is set by builds that have no Go module or Git information, such as
// the container image: -ldflags "-X <this package>.linked=<commit>".
var linked string

// String returns the module version, else the Git commit the program was built
// from, else "unknown".
func String() string {
	if linked != "" {
		return linked
	}
	info, _ := debug.ReadBuildInfo()
	return fromBuild(info)
}

func fromBuild(info *debug.BuildInfo) string {
	if info == nil {
		return "unknown"
	}
	if v := info.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	revision, dirty := "unknown", ""
	for _, setting := range info.Settings {
		switch {
		case setting.Key == "vcs.revision" && setting.Value != "":
			revision = setting.Value
		case setting.Key == "vcs.modified" && setting.Value == "true":
			dirty = "+dirty"
		}
	}
	if revision == "unknown" {
		return revision
	}
	return revision + dirty
}
