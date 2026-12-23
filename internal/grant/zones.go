package grant

import (
	"archive/zip"
	_ "embed"
	"io"
	"strings"
	"sync"
	"time"
)

// TimeZoneRelease is the release of the IANA time zone database in
// zoneinfo.zip. update-zoneinfo.sh replaces the archive and both constants.
const TimeZoneRelease = "2026c"

const zoneArchiveSHA256 = "b2d18a7c8fa8142097a48c99609fb3c92db5ee98bc740294e57eab8ae9f94779"

// The archive is embedded so that a time zone means the same on every machine:
// time.LoadLocation would prefer the files of the system.
//
//go:embed zoneinfo.zip
var zoneArchive string

var zoneFiles = sync.OnceValue(func() map[string]*zip.File {
	archive, err := zip.NewReader(strings.NewReader(zoneArchive), int64(len(zoneArchive)))
	if err != nil {
		panic("embedded time zone data: " + err.Error())
	}
	files := make(map[string]*zip.File, len(archive.File))
	for _, file := range archive.File {
		files[file.Name] = file
	}
	return files
})

// zones holds loaded locations. Only names of the archive get into it.
var zones sync.Map

// Location returns the rules of a time zone from the embedded data. The name
// must be spelled exactly as in the IANA database.
func Location(name string) (*time.Location, bool) {
	if zone, ok := zones.Load(name); ok {
		return zone.(*time.Location), true
	}
	file, ok := zoneFiles()[name]
	if !ok {
		return nil, false
	}
	r, err := file.Open()
	if err != nil {
		return nil, false
	}
	defer r.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, false
	}
	zone, err := time.LoadLocationFromTZData(name, data)
	if err != nil {
		return nil, false
	}
	zones.Store(name, zone)
	return zone, true
}
