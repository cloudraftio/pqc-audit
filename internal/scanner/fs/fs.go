// Package fs scans a filesystem tree for certificates, keys, keystores and
// cryptographic configuration.
package fs

import (
	"bytes"
	"context"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/cloudraftio/pqc-audit/internal/detect"
	"github.com/cloudraftio/pqc-audit/internal/model"
	"github.com/cloudraftio/pqc-audit/internal/scanner"
)

const (
	maxFileSize  = 10 << 20 // files larger than this are skipped
	maxSniffSize = 1 << 20  // files with no telling name are only read up to this size
	source       = "fs"
	maxDERSize   = 64 << 10 // larger SEQUENCE-shaped files are not tried as certificates
)

// SkipDirNames are directory names never descended into.
var SkipDirNames = map[string]bool{".git": true, "node_modules": true}

var pseudoFS = map[string]bool{"/proc": true, "/sys": true, "/dev": true, "/run": true}

var keystoreExt = map[string]bool{".jks": true, ".p12": true, ".pfx": true, ".keystore": true, ".jceks": true, ".bks": true}

var cryptoExt = map[string]bool{".pem": true, ".crt": true, ".cer": true, ".der": true, ".key": true, ".pub": true, ".csr": true, ".ca-bundle": true}

type fsScanner struct {
	root     string
	excludes []string
}

// New returns a scanner for the tree (or single file) at root. excludes are
// glob patterns matched against the path relative to root, the base name,
// and each parent directory.
func New(root string, excludes []string) scanner.Scanner {
	return &fsScanner{root: root, excludes: excludes}
}

func (s *fsScanner) Name() string { return "fs:" + s.root }

// Excluded reports whether rel (a path relative to the scan root) matches
// one of the patterns.
func Excluded(patterns []string, rel string) bool {
	rel = filepath.ToSlash(rel)
	for _, p := range patterns {
		p = strings.TrimSuffix(filepath.ToSlash(p), "/")
		if ok, _ := filepath.Match(p, rel); ok {
			return true
		}
		if ok, _ := filepath.Match(p, filepath.Base(rel)); ok {
			return true
		}
		if strings.HasPrefix(rel, p+"/") {
			return true
		}
	}
	return false
}

func (s *fsScanner) Scan(ctx context.Context, emit func(model.Asset), gap func(model.Gap)) error {
	// The root itself may be a symlink (/etc on macOS); links below it are
	// never followed.
	root, err := filepath.EvalSymlinks(s.root)
	if err != nil {
		return err
	}
	s = &fsScanner{root: root, excludes: s.excludes}
	paths := make(chan string, 256)
	var wg sync.WaitGroup
	workers := runtime.NumCPU()
	if workers > 8 {
		workers = 8
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range paths {
				if ctx.Err() != nil {
					continue
				}
				s.safeScanFile(p, emit, gap)
			}
		}()
	}

	walkErr := filepath.WalkDir(s.root, func(path string, d iofs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			gap(model.Gap{Target: path, Message: "not readable: " + reason(err)})
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(s.root, path)
		if d.IsDir() {
			if path != s.root && (SkipDirNames[d.Name()] || Excluded(s.excludes, rel)) {
				return filepath.SkipDir
			}
			if abs, err := filepath.Abs(path); err == nil && pseudoFS[abs] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || Excluded(s.excludes, rel) {
			return nil // symlinks, sockets and devices are never followed or read
		}
		select {
		case paths <- path:
		case <-ctx.Done():
			return ctx.Err()
		}
		return nil
	})
	close(paths)
	wg.Wait()
	return walkErr
}

func reason(err error) string {
	var pe *iofs.PathError
	if ok := asPathError(err, &pe); ok {
		return pe.Err.Error()
	}
	return err.Error()
}

func asPathError(err error, target **iofs.PathError) bool {
	for err != nil {
		if pe, ok := err.(*iofs.PathError); ok {
			*target = pe
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func isSSHPublic(base string) bool {
	return base == "authorized_keys" || base == "authorized_keys2" || strings.HasSuffix(base, ".pub")
}

// safeScanFile turns a parser panic on one hostile file into a gap, so one
// file cannot abort the whole scan.
func (s *fsScanner) safeScanFile(path string, emit func(model.Asset), gap func(model.Gap)) {
	defer func() {
		if r := recover(); r != nil {
			gap(model.Gap{Target: path, Message: fmt.Sprintf("parser error (please report): %v", r)})
		}
	}()
	s.scanFile(path, emit, gap)
}

func (s *fsScanner) scanFile(path string, emit func(model.Asset), gap func(model.Gap)) {
	info, err := os.Lstat(path)
	if err != nil || info.Size() == 0 || info.Size() > maxFileSize {
		return
	}
	base := strings.ToLower(filepath.Base(path))
	ext := filepath.Ext(base)
	loc := model.Location{Type: model.LocFile, Path: path}

	if keystoreExt[ext] {
		emit(model.Asset{
			Kind: model.KindKeystore, Name: "keystore " + filepath.Base(path),
			Confidence: model.ConfidenceHigh, Source: source, Context: "keystore",
			Locations: []model.Location{loc},
		})
		return
	}

	config := detect.IsConfigCandidate(path)
	named := cryptoExt[ext] || config || isSSHPublic(base) || strings.HasPrefix(base, "ssh_host_") || strings.HasPrefix(base, "id_")
	if !named && info.Size() > maxSniffSize {
		return
	}

	f, err := os.Open(path)
	if err != nil {
		gap(model.Gap{Target: path, Message: "not readable: " + reason(err)})
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize))
	if err != nil {
		gap(model.Gap{Target: path, Message: fmt.Sprintf("read error: %v", err)})
		return
	}

	head := data
	if len(head) > 1024 {
		head = head[:1024]
	}
	binary := bytes.IndexByte(head, 0) >= 0
	// DER certificates are recognised by content: an ASN.1 SEQUENCE of
	// plausible size that parses as X.509, whatever the file is called.
	if !detect.HasPEM(data) && data[0] == 0x30 && len(data) <= maxDERSize {
		if a, ok := detect.ParseDERCert(data, loc, source, "x509"); ok {
			emit(a)
			return
		}
	}
	if binary {
		return
	}

	if detect.HasPEM(data) {
		for _, a := range detect.ParsePEM(data, loc, source, "x509") {
			emit(a)
		}
	}
	if isSSHPublic(base) {
		for _, a := range detect.ParseAuthorizedKeys(data, loc, source) {
			emit(a)
		}
	}
	if config {
		for _, a := range detect.ParseConfig(data, loc, source) {
			emit(a)
		}
	}
}
