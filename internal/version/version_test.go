package version

import (
	"runtime/debug"
	"testing"
)

func TestFromBuild(t *testing.T) {
	revision := debug.BuildSetting{Key: "vcs.revision", Value: "0123abcd"}
	modified := debug.BuildSetting{Key: "vcs.modified", Value: "true"}
	for _, test := range []struct {
		name string
		info *debug.BuildInfo
		want string
	}{
		{"no build information", nil, "unknown"},
		{"installed module", &debug.BuildInfo{Main: debug.Module{Version: "v0.0.0-20261222000000-0123abcd0123"}},
			"v0.0.0-20261222000000-0123abcd0123"},
		{"checkout", &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}, Settings: []debug.BuildSetting{revision}}, "0123abcd"},
		{"changed checkout", &debug.BuildInfo{Settings: []debug.BuildSetting{modified, revision}}, "0123abcd+dirty"},
		{"sources without Git", &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, "unknown"},
	} {
		if got := fromBuild(test.info); got != test.want {
			t.Errorf("%s: %q, want %q", test.name, got, test.want)
		}
	}
	linked = "commit-of-the-image"
	defer func() { linked = "" }()
	if got := String(); got != "commit-of-the-image" {
		t.Errorf("linked value: %q", got)
	}
}
