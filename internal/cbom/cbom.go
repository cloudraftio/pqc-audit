// Package cbom reads and writes the asset inventory as a CycloneDX 1.6
// cryptographic bill of materials. The CBOM carries the inventory only;
// findings are produced by evaluating it against a policy.
package cbom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/cloudraftio/pqc-audit/internal/model"
)

const propPrefix = "pqcaudit:"

// Meta is document-level information for Encode.
type Meta struct {
	ToolVersion string
	Targets     []string
	Timestamp   time.Time
	// Classify, when set, supplies the policy's view of an asset so it can
	// be recorded alongside the inventory.
	Classify func(model.Asset) (status, nist string, category int)
}

func prop(name, value string) cdx.Property {
	return cdx.Property{Name: propPrefix + name, Value: value}
}

func primitive(u model.Usage) cdx.CryptoPrimitive {
	switch u {
	case model.UsageKeyExchange:
		return cdx.CryptoPrimitiveKeyAgree
	case model.UsageSignature:
		return cdx.CryptoPrimitiveSignature
	case model.UsageHash:
		return cdx.CryptoPrimitiveHash
	case model.UsageMAC:
		return cdx.CryptoPrimitiveMAC
	case model.UsageKDF:
		return cdx.CryptoPrimitiveKDF
	case model.UsageEncryption:
		return cdx.CryptoPrimitiveOther
	}
	return cdx.CryptoPrimitiveUnknown
}

func usageOf(p cdx.CryptoPrimitive) model.Usage {
	switch p {
	case cdx.CryptoPrimitiveKeyAgree, cdx.CryptoPrimitiveKEM:
		return model.UsageKeyExchange
	case cdx.CryptoPrimitiveSignature:
		return model.UsageSignature
	case cdx.CryptoPrimitiveHash, cdx.CryptoPrimitiveXOF:
		return model.UsageHash
	case cdx.CryptoPrimitiveMAC:
		return model.UsageMAC
	case cdx.CryptoPrimitiveKDF:
		return model.UsageKDF
	case cdx.CryptoPrimitiveBlockCipher, cdx.CryptoPrimitiveStreamCipher, cdx.CryptoPrimitiveAE, cdx.CryptoPrimitivePKE, cdx.CryptoPrimitiveKeyWrap:
		return model.UsageEncryption
	}
	return model.UsageUnknown
}

func bomRef(a model.Asset) string {
	c := a
	c.Locations = nil
	js, _ := json.Marshal(c)
	sum := sha256.Sum256(js)
	return "crypto/" + hex.EncodeToString(sum[:8])
}

func protocolType(alg string) (cdx.CryptoProtocolType, string) {
	u := strings.ToUpper(alg)
	switch {
	case strings.HasPrefix(u, "TLS"), strings.HasPrefix(u, "SSL"):
		return cdx.CryptoProtocolTypeTLS, strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(u, "TLS"), "SSL"), "V")
	case strings.HasPrefix(u, "SSH"):
		return cdx.CryptoProtocolTypeSSH, ""
	}
	return cdx.CryptoProtocolTypeOther, ""
}

func component(a model.Asset, m Meta) cdx.Component {
	c := cdx.Component{BOMRef: bomRef(a), Type: cdx.ComponentTypeCryptographicAsset, Name: a.Name}
	props := []cdx.Property{
		prop("kind", string(a.Kind)),
		prop("confidence", string(a.Confidence)),
		prop("source", a.Source),
	}
	add := func(name, value string) {
		if value != "" {
			props = append(props, prop(name, value))
		}
	}
	add("algorithm", a.Algorithm)
	if a.KeySize > 0 {
		add("keySize", strconv.Itoa(a.KeySize))
	}
	add("curve", a.Curve)
	add("usage", string(a.Usage))
	add("context", a.Context)
	add("identity", a.Identity)

	var category *int
	if m.Classify != nil {
		status, nist, cat := m.Classify(a)
		add("quantumStatus", status)
		add("nistStatus", nist)
		// Level 0 means "broken by a quantum computer"; a missing category
		// on a safe algorithm means "not stated", so it is left out.
		switch {
		case cat > 0:
			category = &cat
		case status == "broken" || status == "quantum-vulnerable":
			zero := 0
			category = &zero
		}
	}

	switch a.Kind {
	case model.KindLibrary:
		c.Type = cdx.ComponentTypeLibrary
		if a.Library != nil {
			c.Name = a.Library.Name
			c.Version = a.Library.Version
			add("library:ecosystem", a.Library.Ecosystem)
		}
	case model.KindCertificate:
		cp := &cdx.CertificateProperties{CertificateFormat: "X.509"}
		if a.Cert != nil {
			// certificateProperties.serialNumber only exists from CycloneDX
			// 1.7, so the serial travels as a property.
			cp.SubjectName, cp.IssuerName = a.Cert.Subject, a.Cert.Issuer
			add("cert:serial", a.Cert.Serial)
			cp.NotValidBefore = a.Cert.NotBefore.UTC().Format(time.RFC3339)
			cp.NotValidAfter = a.Cert.NotAfter.UTC().Format(time.RFC3339)
			add("cert:signatureAlgorithm", a.Cert.SignatureAlgorithm)
			add("cert:isCA", strconv.FormatBool(a.Cert.IsCA))
			add("cert:selfSigned", strconv.FormatBool(a.Cert.SelfSigned))
		}
		c.CryptoProperties = &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeCertificate, CertificateProperties: cp}
	case model.KindKey, model.KindKeystore:
		rp := &cdx.RelatedCryptoMaterialProperties{Type: cdx.RelatedCryptoMaterialTypePublicKey}
		switch {
		case a.Kind == model.KindKeystore:
			rp.Type = cdx.RelatedCryptoMaterialTypeOther
		case a.Props["private"] == "true":
			rp.Type = cdx.RelatedCryptoMaterialTypePrivateKey
		case a.Source == "k8s":
			rp.Type = cdx.RelatedCryptoMaterialTypeKey
		}
		if a.KeySize > 0 {
			size := a.KeySize
			rp.Size = &size
		}
		c.CryptoProperties = &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial, RelatedCryptoMaterialProperties: rp}
	case model.KindProtocol:
		t, ver := protocolType(a.Algorithm)
		pp := &cdx.CryptoProtocolProperties{Type: t, Version: ver}
		if v := a.Props["version"]; v != "" {
			_, pp.Version = protocolType(v)
		}
		if cs := a.Props["cipher_suite"]; cs != "" {
			pp.CipherSuites = &[]cdx.CipherSuite{{Name: cs}}
		}
		c.CryptoProperties = &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeProtocol, ProtocolProperties: pp}
	default:
		ap := &cdx.CryptoAlgorithmProperties{Primitive: primitive(a.Usage), Curve: a.Curve, NistQuantumSecurityLevel: category}
		if a.KeySize > 0 {
			ap.ParameterSetIdentifier = strconv.Itoa(a.KeySize)
		}
		c.CryptoProperties = &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeAlgorithm, AlgorithmProperties: ap}
	}

	keys := make([]string, 0, len(a.Props))
	for k := range a.Props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		props = append(props, prop("prop:"+k, a.Props[k]))
	}
	c.Properties = &props

	occ := make([]cdx.EvidenceOccurrence, 0, len(a.Locations))
	for _, l := range a.Locations {
		o := cdx.EvidenceOccurrence{Location: l.Path, AdditionalContext: l.Type}
		if l.Detail != "" {
			o.AdditionalContext += ": " + l.Detail
		}
		if l.Line > 0 {
			line := l.Line
			o.Line = &line
		}
		occ = append(occ, o)
	}
	if len(occ) > 0 {
		c.Evidence = &cdx.Evidence{Occurrences: &occ}
	}
	return c
}

// Encode writes the assets as a CycloneDX 1.6 JSON document.
func Encode(w io.Writer, assets []model.Asset, m Meta) error {
	bom := cdx.NewBOM()
	ts := m.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	sum := sha256.New()
	comps := make([]cdx.Component, 0, len(assets))
	for _, a := range assets {
		c := component(a, m)
		sum.Write([]byte(c.BOMRef))
		comps = append(comps, c)
	}
	// A content-derived serial number, shaped as a version 5 UUID, so the
	// same inventory always yields the same document identity.
	u := sum.Sum(nil)[:16]
	u[6] = u[6]&0x0f | 0x50
	u[8] = u[8]&0x3f | 0x80
	bom.SerialNumber = fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
	var targets []cdx.Property
	for _, t := range m.Targets {
		targets = append(targets, prop("target", t))
	}
	bom.Metadata = &cdx.Metadata{
		Timestamp: ts.UTC().Format(time.RFC3339),
		Tools: &cdx.ToolsChoice{Components: &[]cdx.Component{{
			Type: cdx.ComponentTypeApplication, Name: "pqcaudit", Version: m.ToolVersion,
		}}},
	}
	if len(targets) > 0 {
		bom.Metadata.Properties = &targets
	}
	bom.Components = &comps
	// The document is written directly as 1.6 rather than through
	// EncodeVersion: cyclonedx-go v0.12.0's down-conversion does not know the
	// cryptographic-asset component type and rewrites it to "application".
	// Nothing above uses a field introduced after 1.6.
	bom.SpecVersion = cdx.SpecVersion1_6
	bom.JSONSchema = "http://cyclonedx.org/schema/bom-1.6.schema.json"
	enc := cdx.NewBOMEncoder(w, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	return enc.Encode(bom)
}

var sizedName = regexp.MustCompile(`^(?i)(RSA|DSA|DH)[-_ ]?(\d{3,5})$`)

func fromOwn(c cdx.Component, p map[string]string) model.Asset {
	a := model.Asset{
		Kind: model.Kind(p["kind"]), Name: c.Name, Algorithm: p["algorithm"], Curve: p["curve"],
		Usage: model.Usage(p["usage"]), Confidence: model.Confidence(p["confidence"]),
		Source: p["source"], Context: p["context"], Identity: p["identity"],
	}
	a.KeySize, _ = strconv.Atoi(p["keySize"])
	for k, v := range p {
		if strings.HasPrefix(k, "prop:") {
			if a.Props == nil {
				a.Props = map[string]string{}
			}
			a.Props[strings.TrimPrefix(k, "prop:")] = v
		}
	}
	if a.Kind == model.KindLibrary {
		a.Library = &model.LibraryInfo{Name: c.Name, Version: c.Version, Ecosystem: p["library:ecosystem"]}
		if c.Version != "" {
			a.Name = c.Name + " " + c.Version
		}
	}
	if a.Kind == model.KindCertificate && c.CryptoProperties != nil && c.CryptoProperties.CertificateProperties != nil {
		a.Cert = certInfo(c.CryptoProperties.CertificateProperties)
		a.Cert.SignatureAlgorithm = p["cert:signatureAlgorithm"]
		a.Cert.Serial = p["cert:serial"]
		a.Cert.IsCA = p["cert:isCA"] == "true"
		a.Cert.SelfSigned = p["cert:selfSigned"] == "true"
	}
	return a
}

func certInfo(cp *cdx.CertificateProperties) *model.CertInfo {
	ci := &model.CertInfo{Subject: cp.SubjectName, Issuer: cp.IssuerName}
	ci.NotBefore, _ = time.Parse(time.RFC3339, cp.NotValidBefore)
	ci.NotAfter, _ = time.Parse(time.RFC3339, cp.NotValidAfter)
	ci.SelfSigned = cp.SubjectName != "" && cp.SubjectName == cp.IssuerName
	return ci
}

// unresolved marks an asset whose algorithm another tool did not state; it
// classifies as unknown so it is reported rather than silently passed.
const unresolved = "unresolved"

// refAlgorithm follows a bom-ref to an algorithm (directly, or through a key
// that names its algorithm) and returns the algorithm name and key size.
func refAlgorithm(ref string, idx map[string]cdx.Component, depth int) (string, int) {
	c, ok := idx[ref]
	if !ok || depth > 3 || c.CryptoProperties == nil {
		return "", 0
	}
	cp := c.CryptoProperties
	switch cp.AssetType {
	case cdx.CryptoAssetTypeAlgorithm:
		if m := sizedName.FindStringSubmatch(c.Name); m != nil {
			n, _ := strconv.Atoi(m[2])
			return strings.ToUpper(m[1]), n
		}
		return c.Name, 0
	case cdx.CryptoAssetTypeRelatedCryptoMaterial:
		if rp := cp.RelatedCryptoMaterialProperties; rp != nil && rp.AlgorithmRef != "" {
			alg, size := refAlgorithm(string(rp.AlgorithmRef), idx, depth+1)
			if rp.Size != nil && *rp.Size > 0 {
				size = *rp.Size
			}
			return alg, size
		}
	}
	return "", 0
}

func hashOf(sigAlg string) string {
	u := strings.ToUpper(strings.ReplaceAll(sigAlg, "-", ""))
	for _, h := range []string{"MD2", "MD5", "SHA1", "SHA256", "SHA384", "SHA512"} {
		if strings.Contains(u, h) {
			if h == "SHA1" {
				return "SHA-1"
			}
			if strings.HasPrefix(h, "SHA") {
				return "SHA-" + h[3:]
			}
			return h
		}
	}
	return ""
}

// fromForeign maps a cryptographic-asset component written by another tool.
func fromForeign(c cdx.Component, idx map[string]cdx.Component) (model.Asset, bool) {
	cp := c.CryptoProperties
	if c.Type != cdx.ComponentTypeCryptographicAsset || cp == nil {
		return model.Asset{}, false
	}
	a := model.Asset{Name: c.Name, Confidence: model.ConfidenceMedium, Source: "cbom", Usage: model.UsageUnknown}
	switch cp.AssetType {
	case cdx.CryptoAssetTypeAlgorithm:
		a.Kind, a.Algorithm = model.KindAlgorithm, c.Name
		if ap := cp.AlgorithmProperties; ap != nil {
			a.Usage = usageOf(ap.Primitive)
			a.Curve = ap.Curve
			if a.Curve == "" {
				a.Curve = ap.EllipticCurve
			}
			// parameterSetIdentifier is not read as a key size: other tools
			// use it for hash sizes, curve sizes and parameter-set names.
		}
		if m := sizedName.FindStringSubmatch(c.Name); m != nil {
			a.Algorithm = strings.ToUpper(m[1])
			a.KeySize, _ = strconv.Atoi(m[2])
		}
	case cdx.CryptoAssetTypeCertificate:
		a.Kind, a.Usage = model.KindCertificate, model.UsageSignature
		a.Algorithm = unresolved
		if certP := cp.CertificateProperties; certP != nil {
			a.Cert = certInfo(certP)
			if alg, size := refAlgorithm(string(certP.SubjectPublicKeyRef), idx, 0); alg != "" {
				a.Algorithm, a.KeySize = alg, size
			}
			if sig, _ := refAlgorithm(string(certP.SignatureAlgorithmRef), idx, 0); sig != "" {
				a.Cert.SignatureAlgorithm = sig
				if h := hashOf(sig); h != "" {
					a.Props = map[string]string{"sig_hash": h}
				}
			}
		}
	case cdx.CryptoAssetTypeRelatedCryptoMaterial:
		a.Kind = model.KindKey
		a.Algorithm = unresolved
		if m := sizedName.FindStringSubmatch(c.Name); m != nil {
			a.Algorithm = strings.ToUpper(m[1])
			a.KeySize, _ = strconv.Atoi(m[2])
		}
		if c.BOMRef != "" {
			if alg, size := refAlgorithm(c.BOMRef, idx, 0); alg != "" {
				a.Algorithm, a.KeySize = alg, size
			}
		}
		if rp := cp.RelatedCryptoMaterialProperties; rp != nil {
			if rp.Size != nil && *rp.Size > 0 {
				a.KeySize = *rp.Size
			}
			if rp.Type == cdx.RelatedCryptoMaterialTypePrivateKey {
				a.Props = map[string]string{"private": "true"}
			}
		}
	case cdx.CryptoAssetTypeProtocol:
		a.Kind, a.Algorithm = model.KindProtocol, c.Name
		if pp := cp.ProtocolProperties; pp != nil && pp.Version != "" {
			switch pp.Type {
			case cdx.CryptoProtocolTypeTLS:
				a.Algorithm = "TLSv" + strings.TrimPrefix(strings.ToLower(pp.Version), "v")
			case cdx.CryptoProtocolTypeSSH:
				a.Algorithm = "SSH"
			}
		}
	default:
		return model.Asset{}, false
	}
	return a, true
}

var locTypes = map[string]bool{model.LocFile: true, model.LocEndpoint: true, model.LocK8s: true}

func locations(c cdx.Component) []model.Location {
	var out []model.Location
	if c.Evidence != nil && c.Evidence.Occurrences != nil {
		for _, o := range *c.Evidence.Occurrences {
			l := model.Location{Type: model.LocFile, Path: o.Location}
			t, detail, _ := strings.Cut(o.AdditionalContext, ": ")
			if locTypes[t] {
				l.Type, l.Detail = t, detail
			} else {
				l.Detail = o.AdditionalContext
			}
			if o.Line != nil {
				l.Line = *o.Line
			}
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		ref := c.BOMRef
		if ref == "" {
			ref = c.Name
		}
		out = []model.Location{{Type: model.LocFile, Path: "cbom component " + ref}}
	}
	return out
}

// Decode reads a CycloneDX JSON CBOM. Components written by pqcaudit are
// restored exactly; cryptographic-asset components from other tools are
// mapped on a best-effort basis and everything else is ignored.
func Decode(r io.Reader) ([]model.Asset, error) {
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(r, cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		return nil, fmt.Errorf("read CBOM: %w", err)
	}
	if bom.BOMFormat != "CycloneDX" {
		return nil, fmt.Errorf("read CBOM: not a CycloneDX document (bomFormat %q)", bom.BOMFormat)
	}
	idx := map[string]cdx.Component{}
	var index func(cs *[]cdx.Component)
	index = func(cs *[]cdx.Component) {
		if cs == nil {
			return
		}
		for _, c := range *cs {
			if c.BOMRef != "" {
				idx[c.BOMRef] = c
			}
			index(c.Components)
		}
	}
	index(bom.Components)

	var out []model.Asset
	var walk func(cs *[]cdx.Component)
	walk = func(cs *[]cdx.Component) {
		if cs == nil {
			return
		}
		for _, c := range *cs {
			own := map[string]string{}
			if c.Properties != nil {
				for _, p := range *c.Properties {
					if strings.HasPrefix(p.Name, propPrefix) {
						own[strings.TrimPrefix(p.Name, propPrefix)] = p.Value
					}
				}
			}
			var a model.Asset
			ok := false
			if own["kind"] != "" {
				a, ok = fromOwn(c, own), true
			} else {
				a, ok = fromForeign(c, idx)
			}
			if ok {
				a.Locations = locations(c)
				out = append(out, a)
			}
			walk(c.Components)
		}
	}
	walk(bom.Components)
	return out, nil
}
