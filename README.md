<p align="center">
  <img src="docs/assets/banner.png" alt="pqcaudit — find your quantum-vulnerable cryptography before attackers do. Cryptographic SBOM and NIST post-quantum readiness audit for VMs, Kubernetes, source code and TLS endpoints." width="100%">
</p>

<p align="center">
  <a href="https://github.com/cloudraftio/pqc-audit/blob/main/LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-2DE2C6"></a>
  <a href="https://pkg.go.dev/github.com/cloudraftio/pqc-audit"><img alt="Go reference" src="https://img.shields.io/badge/go-reference-7C5CFF"></a>
  <img alt="CycloneDX 1.6 CBOM" src="https://img.shields.io/badge/CBOM-CycloneDX%201.6-2DE2C6">
  <img alt="NIST FIPS 203/204/205" src="https://img.shields.io/badge/NIST-FIPS%20203%20%7C%20204%20%7C%20205-7C5CFF">
</p>

# pqcaudit

Find the cryptography in your systems, see what a quantum computer would break
or what NIST no longer allows, and get told how to fix it.

`pqcaudit` scans **hosts and VMs**, **application source**, **live TLS
endpoints** and **Kubernetes clusters**. It writes the inventory as a
[CycloneDX 1.6](https://cyclonedx.org/capabilities/cbom/) cryptographic bill of
materials (CBOM) and evaluates it against NIST's post-quantum transition
guidance: FIPS 203/204/205, SP 800-208 and NIST IR 8547.

It is a single static binary. It is read-only, sends no telemetry and never
outputs private key material.

```
$ pqcaudit scan --fs /etc --tls example.com
CRITICAL CLS-001  Legacy SSL/TLS protocol version enabled  (2 assets)
  - SSLProtocol TLSv1
      /etc/apache2/extra/httpd-ssl.conf:79
  Fix (apache): Set `SSLProtocol -all +TLSv1.2 +TLSv1.3`.

HIGH     PQC-001  No post-quantum key exchange offered  (1 asset)
  - TLS endpoint example.com:443
  Fix (tls): Enable TLS 1.3 with the X25519MLKEM768 group on this endpoint. ...
```

## Install

**Homebrew** (macOS and Linux):

```sh
brew install cloudraftio/tap/pqcaudit
```

Upgrade with `brew upgrade pqcaudit`.

**Go:**

```sh
go install github.com/cloudraftio/pqc-audit/cmd/pqcaudit@latest
```

Or download a binary from [Releases](https://github.com/cloudraftio/pqc-audit/releases), or use the container image `ghcr.io/cloudraftio/pqcaudit`.

## Usage

```sh
# A host or VM: certificates, keys, sshd/ssh, nginx, Apache, HAProxy, OpenSSL config
sudo pqcaudit scan --fs /etc --fs /opt

# Application source: crypto API calls in Go, Python, Java/Kotlin, JS/TS, C/C++, Rust, C#,
# plus crypto libraries in go.mod, package.json, requirements.txt, pom.xml, Cargo.toml ...
pqcaudit scan --source . --exclude '*_test.go'

# Live TLS endpoints: protocol versions, negotiated group, hybrid ML-KEM support, chain
pqcaudit scan --tls api.example.com --tls 10.0.0.5:8443

# Kubernetes: TLS secrets (certificate only), CA bundles, ingress/gateway hosts,
# cert-manager Certificates, webhook and APIService CA bundles, the API server endpoint
pqcaudit scan --k8s --context prod --namespace payments

# All at once, one CBOM
pqcaudit scan --fs /etc --source ./app --tls app.example.com --k8s
```

Every scan writes `pqcaudit-cbom.json`. Use `--cbom PATH` to change the
path or `--cbom ''` to skip it. Findings go to stdout.

| Flag | |
|---|---|
| `--format table\|json\|sarif\|markdown\|html` | findings format (SARIF works with GitHub code scanning; HTML is a self-contained page for non-technical readers) |
| `-o FILE` | write findings to a file |
| `--fail-on critical\|high\|medium\|low` | exit 1 when a finding is at or above this severity |
| `--exclude GLOB` | skip paths in `--fs`/`--source` scans |
| `--policy FILE` | merge a policy overlay (below) |

Exit codes: `0` ok, `1` findings at or above `--fail-on`, `2` usage error or a
target that could not be scanned. Other targets still run and are reported.

### Share an HTML report

```sh
pqcaudit scan --fs /etc --tls example.com --format json -o findings.json
pqcaudit report findings.json -o report.html
```

`report` turns saved JSON findings into a single self-contained HTML page
(no external requests, light and dark themes, prints cleanly to PDF). It opens
with an overall verdict and a count per severity. Each finding explains the
risk in plain language, then gives the technical reason and a suggested fix,
and lists the affected items. A short primer on post-quantum cryptography and
a glossary are included for readers who are not security specialists. You can
also write HTML straight from a scan with `--format html`.

`report` accepts any output format, for example
`pqcaudit report findings.json --format markdown -o report.md`. The plain-language
explanations come from each rule's `summary` field in the policy, so a policy
overlay can reword them for your organisation.

### Re-evaluate a CBOM

```sh
pqcaudit evaluate pqcaudit-cbom.json --format markdown -o report.md
```

This also accepts CycloneDX CBOMs from other tools. Their algorithm names are
mapped through the catalog's aliases.

### In a cluster

```sh
kubectl apply -f deploy/rbac.yaml -f deploy/job.yaml
kubectl -n pqcaudit logs job/pqcaudit
```

The ClusterRole only grants `list`. Remove the `secrets` rule if you don't
want the tool to see Secrets; the scan will then report that gap and continue.

## How findings are graded

Each asset gets two independent labels:

- **Quantum status:** `broken` (insecure today), `weak`, `quantum-vulnerable`
  (broken by Shor's algorithm: RSA, DH, ECDH, ECDSA, EdDSA), `hybrid`,
  `quantum-safe`, or `neutral` for protocols whose safety depends on configuration.
- **NIST status:** `approved`, `deprecated`, `disallowed`, `pending` (selected
  but not yet published: FN-DSA, HQC) or `not-approved` (e.g. ChaCha20,
  sntrup761, pre-standard Kyber).

| Severity | Typical cause |
|---|---|
| critical | broken algorithm, key size or protocol (MD5, SHA-1 signatures, 3DES, RC4, RSA < 2048, TLS 1.0/1.1) |
| high | quantum-vulnerable **key exchange or encryption** (harvest now, decrypt later), endpoint with no hybrid ML-KEM, certificate valid past 2035 |
| medium | quantum-vulnerable signatures, certificates and keys of unknown use, trust anchors |
| low | library/runtime that cannot do PQC, non-NIST PQC algorithms, uninspected keystores |
| info | already hybrid or post-quantum, unrecognised algorithms |

Source-code findings come from text patterns. They are marked low confidence
and capped at medium, so a checksum MD5 alone cannot fail a `--fail-on high` build.

List the rules with `pqcaudit policy list`, see one in full with
`pqcaudit policy show PQC-001`, and list the algorithm catalog with
`pqcaudit policy list --algorithms`.

## Policy overlays

The policy is data (`internal/policy/data/policy.yaml`). Override any part of
it without forking:

```yaml
# my-policy.yaml
timeline: {disallow_after: 2033}        # stricter internal deadline
disable: [PQC-007]                      # we track keystores elsewhere
algorithms:                             # merged by name
  - {name: MyHSM-KEM, primitive: kem, status: quantum-safe, nist: not-approved}
rules:                                  # merged by id; new ids are evaluated first
  - id: PQC-004
    class: quantum
    title: Quantum-vulnerable certificate
    severity: high
    match: {kind: [certificate], status: [quantum-vulnerable]}
    rationale: Internal policy treats all classical certificates as high.
    references: [IR8547]
    remediation: {default: Follow the internal PKI migration runbook.}
```

```sh
pqcaudit scan --fs /etc --policy my-policy.yaml
```

## What it does not cover (yet)

Compiled binaries and shared libraries, container images (unpack the image and
use `--fs`), password-protected keystores (flagged for manual review), cloud
KMS/HSM keys, SSH endpoint probing, STARTTLS, and data-flow analysis of
source. Cipher-suite enumeration on TLS endpoints is limited to what Go's TLS
stack can offer. **A clean report means nothing was found in what was scanned,
not that a system is ready for post-quantum cryptography.**

## Standards

The built-in policy records the date its standards status was last checked
(`pqcaudit policy list` prints it). As of that date it follows:

- [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) (final, Oct 2026): quantum-vulnerable signatures and key establishment are deprecated after 2030 and disallowed after 2035
- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) ML-KEM, [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) ML-DSA, [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) SLH-DSA, [SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final) LMS/XMSS
- [SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) for hybrid KEM combiners, [SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final), [SP 800-52 Rev. 2](https://csrc.nist.gov/pubs/sp/800/52/r2/final)

## Development

```sh
make test    # go test -race ./...
make lint
make build   # bin/pqcaudit
make golden  # regenerate report snapshots after an intended output change
```

Releases are cut by pushing a tag (`git tag v0.2.0 && git push origin v0.2.0`).
The release workflow runs GoReleaser, which publishes the binaries, the
container images and the Homebrew cask in
[cloudraftio/homebrew-tap](https://github.com/cloudraftio/homebrew-tap). It needs
a `HOMEBREW_TAP_TOKEN` repository secret: a fine-grained token with
read/write access to the contents of that tap repository.

Design notes: `docs/superpowers/specs/2026-12-03-pqc-audit-design.md`.

## License

Apache-2.0

## About

pqcaudit is built and maintained by [CloudRaft](https://www.cloudraft.io).
