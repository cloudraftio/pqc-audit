package fs

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/cloudraftio/pqc-audit/internal/model"
	"github.com/cloudraftio/pqc-audit/internal/scanner"
	"github.com/cloudraftio/pqc-audit/internal/testutil"
)

func write(t *testing.T, root, rel string, data []byte) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func tree(t *testing.T) string {
	root := t.TempDir()
	c := testutil.GenCert(t, "rsa2048", "web.test", time.Now().AddDate(1, 0, 0))
	other := testutil.GenCert(t, "ecdsa", "other.test", time.Now().AddDate(1, 0, 0))
	write(t, root, "etc/ssl/web.pem", c.CertPEM)
	write(t, root, "etc/ssl/copy-of-web.pem", c.CertPEM)
	write(t, root, "etc/ssl/web.key", c.KeyPEM)
	write(t, root, "etc/ssl/web.der", c.DER)
	write(t, root, "etc/ssh/sshd_config", []byte("KexAlgorithms curve25519-sha256\nCiphers 3des-cbc\n"))
	write(t, root, "etc/nginx/nginx.conf", []byte("ssl_protocols TLSv1 TLSv1.3;\n"))
	write(t, root, "app/store.jks", []byte{0xfe, 0xed, 0xfe, 0xed, 0, 0})
	write(t, root, "app/blob.bin", append([]byte{0, 1, 2, 3}, []byte("-----BEGIN CERTIFICATE-----")...))
	write(t, root, "app/readme.txt", []byte("put -----BEGIN CERTIFICATE----- here"))
	write(t, root, "node_modules/x/cert.pem", other.CertPEM)
	write(t, root, "skipme/cert.pem", other.CertPEM)
	return root
}

func run(t *testing.T, s scanner.Scanner) ([]model.Asset, []model.Gap) {
	t.Helper()
	inv, gaps, _ := scanner.Run(context.Background(), []scanner.Scanner{s})
	return inv.Assets(), gaps
}

func TestScanTree(t *testing.T) {
	root := tree(t)
	assets, gaps := run(t, New(root, []string{"skipme"}))
	if len(gaps) != 0 {
		t.Errorf("unexpected gaps: %v", gaps)
	}
	var got []string
	for _, a := range assets {
		got = append(got, string(a.Kind)+":"+a.Algorithm)
		if a.Kind == model.KindCertificate {
			if a.Algorithm != "RSA" {
				t.Errorf("certificate from an excluded directory was scanned: %+v", a.Locations)
			}
			if len(a.Locations) != 3 {
				t.Errorf("certificate should be deduplicated across 3 files, got %v", a.Locations)
			}
		}
	}
	sort.Strings(got)
	want := []string{
		"algorithm:3des-cbc", "algorithm:curve25519-sha256", "certificate:RSA", "key:RSA", "keystore:",
		"protocol:SSH", "protocol:TLSv1", "protocol:TLSv1.3",
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("assets:\n got %v\nwant %v", got, want)
	}
}

func TestUnreadableDirIsAGap(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read everything")
	}
	root := tree(t)
	locked := filepath.Join(root, "locked")
	write(t, root, "locked/cert.pem", []byte("x"))
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o755) })
	secret := filepath.Join(root, "etc/ssl/noperm.pem")
	write(t, root, "etc/ssl/noperm.pem", []byte("-----BEGIN CERTIFICATE-----"))
	os.Chmod(secret, 0)

	assets, gaps := run(t, New(root, nil))
	if len(gaps) != 2 {
		t.Fatalf("want 2 gaps (dir and file), got %v", gaps)
	}
	if len(assets) < 5 {
		t.Errorf("scan did not continue past unreadable entries: %d assets", len(assets))
	}
}

func TestMissingRootFailsAndCancel(t *testing.T) {
	_, gaps, failed := scanner.Run(context.Background(), []scanner.Scanner{New(filepath.Join(t.TempDir(), "nope"), nil)})
	if !failed || len(gaps) != 1 {
		t.Errorf("missing root: failed=%v gaps=%v", failed, gaps)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	inv, _, failed := scanner.Run(ctx, []scanner.Scanner{New(tree(t), nil)})
	if !failed || len(inv.Assets()) != 0 {
		t.Errorf("cancelled scan: failed=%v assets=%d", failed, len(inv.Assets()))
	}
}

func TestSymlinkNotFollowed(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	c := testutil.GenCert(t, "ecdsa", "outside.test", time.Now().AddDate(1, 0, 0))
	write(t, outside, "cert.pem", c.CertPEM)
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skip(err)
	}
	os.Symlink(filepath.Join(outside, "cert.pem"), filepath.Join(root, "cert.pem"))
	assets, _ := run(t, New(root, nil))
	if len(assets) != 0 {
		t.Errorf("symlink followed: %+v", assets)
	}
}
