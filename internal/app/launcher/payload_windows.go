//go:build windows && amd64

package launcher

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"suhang/usbnet/internal/app/macconnection"
	"suhang/usbnet/internal/dependencies"
)

//go:embed assets/desktop.zip assets/mac-payload.zip assets/mac-sources.json assets/notices.txt assets/setup-license.txt assets/sources.json assets/wintun-0.14.1.zip assets/zadig-2.9.exe
var payload embed.FS

func bundledDependencyArchive(a dependencies.Asset) []byte {
	name := ""
	if a.ID == "wintun" && a.Version == "0.14.1" {
		name = "assets/wintun-0.14.1.zip"
	}
	if a.ID == "zadig" && a.Version == "2.9" {
		name = "assets/zadig-2.9.exe"
	}
	if name == "" {
		return nil
	}
	b, _ := payload.ReadFile(name)
	return b
}

func writeNotices(dir string) error {
	for name, src := range map[string]string{"LICENSES.txt": "assets/notices.txt", "SOURCES.json": "assets/sources.json", "MAC-SOURCES.json": "assets/mac-sources.json", "MAC-LICENSES.txt": "assets/notices.txt"} {
		b, e := payload.ReadFile(src)
		if e != nil {
			return e
		}
		path := filepath.Join(dir, name)
		if old, e := os.ReadFile(path); e == nil {
			if bytes.Equal(old, b) {
				continue
			}
			return errors.New("notice destination already exists")
		}
		f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		_, e = f.Write(b)
		ce := f.Close()
		if e != nil {
			return e
		}
		if ce != nil {
			return ce
		}
	}
	return nil
}

// Embedded FS openFile implements ReaderAt over immutable image data.
func macArchive(name string) (macconnection.RuntimeArchive, error) {
	f, e := payload.Open(name)
	if e != nil {
		return macconnection.RuntimeArchive{}, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return macconnection.RuntimeArchive{}, e
	}
	reader, ok := f.(io.ReaderAt)
	if !ok {
		return macconnection.RuntimeArchive{}, fmt.Errorf("embedded archive is not seekable")
	}
	return macconnection.RuntimeArchive{Reader: reader, Size: info.Size()}, nil
}
