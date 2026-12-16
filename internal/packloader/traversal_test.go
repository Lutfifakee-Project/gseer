package packloader

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
)

func writeTraversalArchive(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "../evil.txt", Mode: 0o644, Size: 4}); err != nil {
		return err
	}
	if _, err := io.WriteString(tw, "evil"); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}
