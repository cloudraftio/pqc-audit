// Package tlsprobe audits a live TLS endpoint by performing handshakes.
// Cipher and group coverage is limited to what Go's crypto/tls can offer.
package tlsprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/cloudraftio/pqc-audit/internal/detect"
	"github.com/cloudraftio/pqc-audit/internal/model"
	"github.com/cloudraftio/pqc-audit/internal/scanner"
)

const sourceName = "tls"

// Timeout bounds each handshake.
var Timeout = 10 * time.Second

var hybridGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

func isHybrid(id tls.CurveID) bool {
	for _, g := range hybridGroups {
		if g == id {
			return true
		}
	}
	return false
}

var versionNames = map[uint16]string{
	tls.VersionTLS10: "TLSv1.0", tls.VersionTLS11: "TLSv1.1", tls.VersionTLS12: "TLSv1.2", tls.VersionTLS13: "TLSv1.3",
}

// allSuites offers every TLS 1.0-1.2 suite Go implements, including the
// insecure ones, so servers that only speak legacy suites (static RSA key
// transport, 3DES, RC4) are audited instead of failing the handshake.
func allSuites() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

// NormalizeAddr accepts host, host:port or an https URL and returns host:port.
func NormalizeAddr(addr string) string {
	addr = strings.TrimPrefix(strings.TrimPrefix(addr, "https://"), "tls://")
	if i := strings.IndexByte(addr, '/'); i >= 0 {
		addr = addr[:i]
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "443")
	}
	return addr
}

func handshake(ctx context.Context, addr string, cfg *tls.Config) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	d := tls.Dialer{NetDialer: &net.Dialer{}, Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState(), nil
}

// Probe performs the handshakes and returns the endpoint's assets.
func Probe(ctx context.Context, addr string) ([]model.Asset, error) {
	addr = NormalizeAddr(addr)
	host, _, _ := net.SplitHostPort(addr)
	base := func() *tls.Config {
		// Verification is off on purpose: this audits what the server
		// presents and never sends application data.
		return &tls.Config{InsecureSkipVerify: true, ServerName: host, MinVersion: tls.VersionTLS10, CipherSuites: allSuites()} //nolint:gosec
	}
	loc := model.Location{Type: model.LocEndpoint, Path: addr}

	st, err := handshake(ctx, addr, base())
	if err != nil {
		return nil, fmt.Errorf("TLS handshake with %s: %w", addr, err)
	}

	props := map[string]string{
		"version":      versionNames[st.Version],
		"cipher_suite": tls.CipherSuiteName(st.CipherSuite),
	}
	if st.CurveID != 0 {
		props["group"] = st.CurveID.String()
	}

	hybrid := isHybrid(st.CurveID)
	hybridGroup := st.CurveID
	if !hybrid && st.Version == tls.VersionTLS13 {
		cfg := base()
		cfg.MinVersion = tls.VersionTLS13
		cfg.CurvePreferences = hybridGroups
		if hs, err := handshake(ctx, addr, cfg); err == nil && isHybrid(hs.CurveID) {
			hybrid, hybridGroup = true, hs.CurveID
		}
	}
	props["pq_hybrid"] = fmt.Sprint(hybrid)
	if !hybrid && st.Version != tls.VersionTLS13 {
		props["reason"] = "server did not negotiate TLS 1.3, which post-quantum key exchange requires"
	}

	var out []model.Asset
	var legacy []string
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		accepted := st.Version == v
		if !accepted {
			cfg := base()
			cfg.MinVersion, cfg.MaxVersion = v, v
			_, err := handshake(ctx, addr, cfg)
			accepted = err == nil
		}
		if accepted {
			legacy = append(legacy, versionNames[v])
			out = append(out, model.Asset{
				Kind: model.KindProtocol, Name: versionNames[v] + " accepted by " + addr, Algorithm: versionNames[v],
				Confidence: model.ConfidenceHigh, Source: sourceName, Context: "tls",
				Locations: []model.Location{loc},
			})
		}
	}
	if len(legacy) > 0 {
		props["legacy_versions"] = strings.Join(legacy, ",")
	}

	// Chain verification is informational only.
	if len(st.PeerCertificates) > 0 {
		inter := x509.NewCertPool()
		for _, c := range st.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		_, verr := st.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter})
		props["chain_verified"] = fmt.Sprint(verr == nil)
	}

	out = append(out, model.Asset{
		Kind: model.KindProtocol, Name: "TLS endpoint " + addr, Algorithm: "TLS",
		Usage: model.UsageKeyExchange, Confidence: model.ConfidenceHigh,
		Source: sourceName, Context: "tls", Identity: "tls:" + addr,
		Props: props, Locations: []model.Location{loc},
	})

	if hybrid {
		out = append(out, model.Asset{
			Kind: model.KindAlgorithm, Name: "TLS key exchange group " + hybridGroup.String(), Algorithm: hybridGroup.String(),
			Usage: model.UsageKeyExchange, Confidence: model.ConfidenceHigh, Source: sourceName, Context: "tls",
			Locations: []model.Location{loc},
		})
	}
	for _, part := range detect.CipherSuiteAlgorithms(tls.CipherSuiteName(st.CipherSuite)) {
		out = append(out, model.Asset{
			Kind: model.KindAlgorithm, Name: "TLS cipher suite " + tls.CipherSuiteName(st.CipherSuite), Algorithm: part.Algorithm,
			Usage: part.Usage, Confidence: model.ConfidenceHigh, Source: sourceName, Context: "tls",
			Locations: []model.Location{loc},
		})
	}
	for i, c := range st.PeerCertificates {
		l := loc
		l.Detail = fmt.Sprintf("chain[%d]", i)
		out = append(out, detect.CertAsset(c, l, sourceName, "x509"))
	}
	return out, nil
}

type probeScanner struct{ addr string }

// New returns a scanner for one endpoint.
func New(addr string) scanner.Scanner { return &probeScanner{addr: NormalizeAddr(addr)} }

func (p *probeScanner) Name() string { return "tls:" + p.addr }

func (p *probeScanner) Scan(ctx context.Context, emit func(model.Asset), _ func(model.Gap)) error {
	assets, err := Probe(ctx, p.addr)
	if err != nil {
		return err
	}
	for _, a := range assets {
		emit(a)
	}
	return nil
}
