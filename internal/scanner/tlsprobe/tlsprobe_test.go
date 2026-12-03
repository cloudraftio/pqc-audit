package tlsprobe

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/cloudraftio/pqc-audit/internal/model"
	"github.com/cloudraftio/pqc-audit/internal/scanner"
	"github.com/cloudraftio/pqc-audit/internal/testutil"
)

func serve(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	cert := testutil.GenCert(t, "ecdsa", "localhost", time.Now().AddDate(1, 0, 0))
	cfg.Certificates = []tls.Certificate{cert.TLS}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				c.(*tls.Conn).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

func find(assets []model.Asset, kind model.Kind, alg string) (model.Asset, bool) {
	for _, a := range assets {
		if a.Kind == kind && a.Algorithm == alg {
			return a, true
		}
	}
	return model.Asset{}, false
}

func TestDefaultServerOffersHybrid(t *testing.T) {
	addr := serve(t, &tls.Config{})
	assets, err := Probe(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	ep, ok := find(assets, model.KindProtocol, "TLS")
	if !ok || ep.Props["pq_hybrid"] != "true" || ep.Props["version"] != "TLSv1.3" || ep.Props["group"] != "X25519MLKEM768" {
		t.Errorf("endpoint asset: %+v", ep)
	}
	if ep.Props["chain_verified"] != "false" {
		t.Errorf("self-signed chain reported as verified")
	}
	if _, ok := find(assets, model.KindAlgorithm, "X25519MLKEM768"); !ok {
		t.Error("hybrid group asset missing")
	}
	c, ok := find(assets, model.KindCertificate, "ECDSA")
	if !ok || c.Locations[0].Type != model.LocEndpoint || c.Locations[0].Detail != "chain[0]" {
		t.Errorf("certificate asset: %+v", c)
	}
	if _, ok := find(assets, model.KindProtocol, "TLSv1.0"); ok {
		t.Error("default server should not accept TLS 1.0")
	}
}

func TestClassicalOnlyServer(t *testing.T) {
	addr := serve(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}})
	assets, err := Probe(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	ep, _ := find(assets, model.KindProtocol, "TLS")
	if ep.Props["pq_hybrid"] != "false" || ep.Props["group"] != "X25519" {
		t.Errorf("endpoint asset: %+v", ep.Props)
	}
}

func TestHybridSupportedButNotPreferred(t *testing.T) {
	// The server prefers X25519 but also accepts the hybrid group.
	addr := serve(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}})
	assets, err := Probe(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	ep, _ := find(assets, model.KindProtocol, "TLS")
	if ep.Props["pq_hybrid"] != "true" {
		t.Errorf("hybrid support not detected: %+v", ep.Props)
	}
}

func TestLegacyVersions(t *testing.T) {
	addr := serve(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12})
	assets, err := Probe(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"TLSv1.0", "TLSv1.1"} {
		if _, ok := find(assets, model.KindProtocol, v); !ok {
			t.Errorf("%s not reported", v)
		}
	}
	ep, _ := find(assets, model.KindProtocol, "TLS")
	if ep.Props["pq_hybrid"] != "false" || ep.Props["version"] != "TLSv1.2" || ep.Props["legacy_versions"] != "TLSv1.0,TLSv1.1" || ep.Props["reason"] == "" {
		t.Errorf("endpoint asset: %+v", ep.Props)
	}
}

func TestUnreachableAndNonTLS(t *testing.T) {
	old := Timeout
	Timeout = 2 * time.Second
	defer func() { Timeout = old }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()

	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	go func() {
		for {
			c, err := plain.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			c.Close()
		}
	}()

	good := serve(t, &tls.Config{})
	inv, gaps, failed := scanner.Run(context.Background(), []scanner.Scanner{New(closed), New(plain.Addr().String()), New(good)})
	if !failed || len(gaps) != 2 {
		t.Errorf("failed=%v gaps=%v", failed, gaps)
	}
	if _, ok := find(inv.Assets(), model.KindProtocol, "TLS"); !ok {
		t.Error("reachable endpoint was not scanned after failures")
	}
}

func TestNormalizeAddr(t *testing.T) {
	for in, want := range map[string]string{
		"example.com": "example.com:443", "example.com:8443": "example.com:8443",
		"https://example.com/path": "example.com:443", "[::1]:443": "[::1]:443", "::1": "[::1]:443",
	} {
		if got := NormalizeAddr(in); got != want {
			t.Errorf("NormalizeAddr(%q) = %q, want %q", in, got, want)
		}
	}
}
