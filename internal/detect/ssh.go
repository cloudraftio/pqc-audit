package detect

import (
	"bufio"
	"bytes"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/cloudraftio/pqc-audit/internal/model"
)

func sshKeyInfo(pk ssh.PublicKey) keyInfo {
	if cp, ok := pk.(ssh.CryptoPublicKey); ok {
		if ki := describePublic(cp.CryptoPublicKey()); ki.Algorithm != "" {
			return ki
		}
	}
	t := pk.Type()
	switch {
	case strings.Contains(t, "ed25519"):
		return keyInfo{Algorithm: "Ed25519", Bits: 256, Usage: model.UsageSignature}
	case strings.Contains(t, "ecdsa"):
		return keyInfo{Algorithm: "ECDSA", Usage: model.UsageSignature}
	case strings.Contains(t, "rsa"):
		return keyInfo{Algorithm: "RSA"}
	case strings.Contains(t, "dss"):
		return keyInfo{Algorithm: "DSA", Usage: model.UsageSignature}
	}
	return keyInfo{Algorithm: t}
}

// ParseAuthorizedKeys reads OpenSSH public key lines (authorized_keys,
// *.pub, ssh_host_*_key.pub). Lines that do not parse are skipped.
func ParseAuthorizedKeys(data []byte, loc model.Location, source string) []model.Asset {
	var out []model.Asset
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
		if err != nil {
			continue
		}
		ki := sshKeyInfo(pk)
		ki.Usage = model.UsageSignature
		l := loc
		l.Line = line
		out = append(out, keyAsset(ki, false, l, source, "sshd"))
	}
	return out
}
