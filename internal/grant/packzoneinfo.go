//go:build ignore

// Run by update-zoneinfo.sh. Go stores the zones uncompressed. Keep their
// names, order and contents, but deflate each one for embedding in Scopex.
package main

import (
	"archive/zip"
	"bytes"
	"io/fs"
	"log"
	"os"
)

func main() {
	source, err := zip.OpenReader(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	defer source.Close()

	var packed bytes.Buffer
	archive := zip.NewWriter(&packed)
	for _, file := range source.File {
		data, err := fs.ReadFile(&source.Reader, file.Name)
		if err != nil {
			log.Fatal(err)
		}
		dst, err := archive.Create(file.Name)
		if err != nil {
			log.Fatal(err)
		}
		if _, err := dst.Write(data); err != nil {
			log.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile("zoneinfo.zip", packed.Bytes(), 0o644); err != nil {
		log.Fatal(err)
	}
}
