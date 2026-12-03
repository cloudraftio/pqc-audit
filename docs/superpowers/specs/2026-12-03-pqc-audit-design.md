# pqc-audit — design (v1)

Date: 2026-12-03
Status: awaiting approval

## Intent

An open-source Go tool that anyone can run to answer three questions about a
system: *what cryptography is in use here, which of it will not survive a
quantum adversary or is out of line with current NIST/FIPS guidance, and what
do I change to fix it?*

It inventories cryptography on a host/VM filesystem, in a Kubernetes cluster,
in application source trees, and on live TLS endpoints; writes the inventory as
a cryptographic SBOM (CBOM); evaluates it against a post-quantum policy; and
reports findings with concrete remediation guidance.

Why: PQC migration starts with an inventory, and most teams do not have one.
Existing options are either source-only, commercial, or need a toolchain
assembled around them. The audience is any engineer or security team, so the
tool has to be trivially installable and safe to run in production.

*Stated by the user:* Go; CBOM generation across VM, Kubernetes and
applications; identify what is vulnerable or not aligned with the latest FIPS
and NIST PQC standards; give fix guidance; open source, usable by anyone.
*Everything else below is the author's call* and is open to correction.

## Goals

- One static binary, no runtime dependencies, read-only.
- One command can scan several targets and produce one combined CBOM.
- CBOM in CycloneDX 1.6 JSON, so other tools can consume it.
- Policy is data (embedded YAML, user-overridable), each rule citing the
  standard it comes from.
- Every finding carries: what, where, why it matters, severity, and how to fix
  it in the context it was found (nginx, sshd, Go code, cert-manager...).
- Usable in CI: SARIF output and a `--fail-on <severity>` exit code.
- Can evaluate a CBOM produced by another tool.

## Non-goals (v1)

- Compiled-binary / shared-library analysis.
- Container image scanning (works today only by pointing the filesystem
  scanner at an unpacked image).
- Cloud KMS, HSM, database-encryption and cloud load balancer inventory.
- Remote host scanning over SSH (run the binary on the host instead).
- Live SSH endpoint probing (sshd *config* is covered).
- Continuous monitoring, operator, server, dashboard.
- Automatic remediation.
- CMVP / FIPS 140-3 module-validation lookups.
- Data-flow or call-graph analysis of source code.
- Profiles other than NIST (CNSA 2.0, BSI, ANSSI): the profile mechanism
  exists, only `nist` ships.

## Anti-goals

- Never read out, log, or emit private key material or secret values. Private
  keys are identified by type/size only; Kubernetes `tls.key` is never parsed
  when the certificate gives the same information.
- Never claim a system is "compliant" or "quantum-safe". The tool reports what
  it observed and says what it did not look at.
- Never modify the target. Kubernetes access is get/list only.
- No network calls other than the TLS endpoints and cluster the user names. No
  telemetry.

## Approaches considered

1. **Self-contained scanner (chosen).** Built-in detectors, own policy engine,
   single binary. Easiest to adopt and to run on locked-down hosts; costs us
   writing each detector, so v1 depth is bounded.
2. **Orchestrator over syft/trivy/semgrep/testssl.** Fast breadth, but users
   must install and version-match a toolchain and results are inconsistent.
   Works against "anyone can use it".
3. **Agent + central server.** Right for continuous monitoring, far too heavy
   for a first version.

Chosen: 1, built as library packages plus a thin CLI so that 3 can be added on
top later. The user left the how to the author; this is the author's pick.

## CLI

Binary name `pqcaudit`. Module path `github.com/cloudraftio/pqc-audit`. License
Apache-2.0.

```
pqcaudit scan [targets] [output flags]
  --fs PATH            scan a filesystem tree (repeatable)
  --source PATH        scan application source (repeatable)
  --tls HOST:PORT      probe a live TLS endpoint (repeatable)
  --k8s                scan the current kube context (or in-cluster)
    --kubeconfig, --context, --namespace (default: all namespaces)
  --cbom FILE          write CycloneDX CBOM (default: pqcaudit-cbom.json)
  --format table|json|sarif|markdown   findings format (default: table)
  --output FILE        findings destination (default: stdout)
  --fail-on critical|high|medium|low|none   (default: none)
  --policy FILE        replace the embedded policy
  --exclude GLOB       skip paths (repeatable)

pqcaudit evaluate CBOM.json [output flags]   evaluate an existing CBOM
pqcaudit policy list | show RULE-ID          inspect the active policy
pqcaudit version
```

At least one target is required for `scan`. Exit codes: 0 ok, 1 findings at or
above `--fail-on`, 2 usage or scan error. A target that fails (cluster
unreachable, endpoint refuses) is reported as a scan error in the output and
the remaining targets still run; the exit code is then 2 unless findings
already make it 1.

## Architecture

```
cmd/pqcaudit/        cobra wiring only
internal/model/      Asset, Location, Finding, Severity
internal/scanner/    Scanner interface + runner
  fs/  source/  tlsprobe/  k8s/
internal/detect/     shared parsers (x509, keys, ssh, config files)
internal/policy/     algorithm catalog, rules, evaluator, embedded YAML
internal/cbom/       CycloneDX 1.6 encode / decode
internal/report/     table, json, sarif, markdown
```

Data flow: scanners emit `Asset`s → deduplicated inventory → written as CBOM
→ policy evaluator turns assets into `Finding`s → reporter renders. `evaluate`
enters the same pipeline at the inventory step by decoding a CBOM.

```go
type Scanner interface {
    Name() string
    Scan(ctx context.Context, emit func(model.Asset)) error
}
```

### Asset model

An asset is one observed use of cryptography:

- `Kind`: algorithm | certificate | key | protocol | library
- `Algorithm`: canonical name from the catalog (e.g. `RSA`, `ECDSA`,
  `ML-KEM-768`, `X25519MLKEM768`, `AES-128-GCM`, `SHA-1`)
- `Params`: key size, curve, mode, as applicable
- `Usage`: key-exchange | signature | encryption | hash | mac | kdf | unknown
- Kind-specific fields: certificate subject/issuer/serial/not-before/
  not-after/signature algorithm; protocol name, version, cipher suites,
  negotiated group; library name and version.
- `Locations`: one or more of file path + line, `host:port`, or Kubernetes
  `kind/namespace/name[#key]`.
- `Confidence`: high (parsed artefact or live handshake) | medium (config
  directive) | low (source text pattern).
- `Source`: which scanner produced it.

Assets are deduplicated on (kind, algorithm, params, identity) with locations
merged; identity is the certificate fingerprint or public-key hash where one
exists.

### Scanners

**Filesystem (`--fs`)** — the VM/host case. Walks the tree with a worker pool;
skips `/proc`, `/sys`, `/dev`, `/run`, `.git`, `node_modules` and anything in
`--exclude`; does not follow symlinks out of the root; skips files over 10 MB.
Detects:

- X.509 certificates, PEM and DER (by content, not just extension): public
  key algorithm and size, signature algorithm, validity.
- Private and public keys in PEM (PKCS#1, PKCS#8, SEC1, OpenSSH): algorithm
  and size. Encrypted keys are recorded as "encrypted, type unknown" unless
  the PEM header names the type.
- SSH: host keys, `authorized_keys`, and `sshd_config` / `ssh_config`
  directives (`KexAlgorithms`, `Ciphers`, `MACs`, `HostKeyAlgorithms`,
  `PubkeyAcceptedAlgorithms`).
- TLS server config: nginx (`ssl_protocols`, `ssl_ciphers`, `ssl_ecdh_curve`),
  Apache (`SSLProtocol`, `SSLCipherSuite`, `SSLOpenSSLConfCmd Groups/Curves`),
  HAProxy (`ssl-default-bind-*`, `curves`).
- OpenSSL config (`openssl.cnf`: `MinProtocol`, `CipherString`, `Groups`) and
  RHEL-style system crypto policy (`/etc/crypto-policies/config`).
- Java keystores (`.jks`, `.p12`, `.pfx`) are recorded as opaque keystore
  assets with an "inspect manually" finding; they are not opened.

Config parsing is directive-level line parsing, not a full grammar for each
server. Unknown directives are ignored.

**Source (`--source`)** — rule-driven text matching, rules in embedded YAML,
grouped by language (Go, Python, Java, JavaScript/TypeScript, C/C++, Rust,
C#). Each rule has file globs, a regular expression, and the asset it implies
(e.g. `rsa.GenerateKey(` in `*.go` → RSA, usage from context; 
`hashlib.md5` → MD5). Lines that are comments in the file's language are
skipped on a best-effort basis. Also reads dependency manifests (`go.mod`,
`package.json`, `requirements.txt`/`pyproject.toml`, `pom.xml`/
`build.gradle`, `Cargo.toml`) and records known cryptographic libraries with
their versions, including whether that version can do PQC (e.g. OpenSSL ≥ 3.5,
Go ≥ 1.24, Bouncy Castle ≥ 1.79, liboqs). All source findings are
confidence `low` or `medium`; the report says so.

**TLS probe (`--tls`)** — using Go's `crypto/tls`:

- one default handshake: negotiated version, cipher suite, key-exchange group,
  full certificate chain as certificate assets;
- one handshake offering only hybrid PQ groups (`X25519MLKEM768`, and the
  other ML-KEM hybrids the Go toolchain supports) to learn whether the server
  supports PQ key exchange;
- one handshake each capped at TLS 1.0, 1.1 and 1.2 to learn which legacy
  versions are accepted.

Certificate verification is off for probing (we are auditing, not trusting),
and the report notes when a chain does not verify. Timeout 10 s per handshake.
STARTTLS is not supported in v1. Cipher-suite enumeration is limited to what
Go's TLS stack can offer, and the report says so.

**Kubernetes (`--k8s`)** — client-go, kubeconfig or in-cluster. Reads:

- Secrets of type `kubernetes.io/tls`: parses `tls.crt` and `ca.crt` only.
- ConfigMaps: any value that contains PEM certificates (CA bundles).
- Ingress `spec.tls` and Gateway API listeners: which secret backs which host,
  so findings name the hostname affected.
- cert-manager `Certificate`, `Issuer`, `ClusterIssuer` (via the dynamic
  client, skipped quietly if the CRDs are absent): requested key algorithm,
  size, duration.
- Validating/Mutating webhook configurations and APIService `caBundle`.
- The API server endpoint itself, via the TLS probe.

Missing RBAC for one resource type is reported as a scan gap, not a failure.
A minimal read-only ClusterRole and a Job manifest ship in `deploy/`.

### Policy

Two embedded YAML documents, both replaceable with `--policy`.

**Algorithm catalog.** For each algorithm: canonical name, aliases (OpenSSL,
IANA, OID, Go, JCA names), primitive, parameters, and a quantum status:

| Status | Meaning | Examples |
|---|---|---|
| `broken` | insecure against classical attackers today | MD5, SHA-1 for signatures, DES, 3DES, RC4, RSA < 2048, DSA, TLS 1.0/1.1, SSLv3 |
| `quantum-vulnerable` | broken by Shor's algorithm | RSA, DH, ECDH, ECDSA, EdDSA, X25519 |
| `quantum-weakened` | security margin reduced by Grover; acceptable but not preferred | AES-128, SHA-224 |
| `hybrid` | classical + PQ combined | X25519MLKEM768, SecP256r1MLKEM768, mlkem768x25519-sha256, sntrup761x25519 |
| `quantum-safe` | NIST-standardised PQC or adequate symmetric | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), LMS/XMSS (SP 800-208), AES-256, SHA-384/512, SHA-3 |
| `unknown` | not in the catalog | reported as informational, never silently passed |

**Rules.** Each rule: id, title, match (status / algorithm / usage / kind /
parameter conditions), severity, standards references, rationale, and
remediation text with optional per-context variants. Default severities:

- **critical** — `broken` anything.
- **high** — `quantum-vulnerable` key exchange or encryption (exposed to
  harvest-now-decrypt-later today); TLS endpoint with no hybrid PQ group.
- **medium** — `quantum-vulnerable` signatures and certificates; raised to
  high if the certificate or key is valid past the NIST disallow date.
- **low** — `quantum-weakened`; crypto library version with no PQC support.
- **info** — `hybrid`, `quantum-safe`, `unknown`.

Standards the shipped `nist` profile draws on: FIPS 203, 204, 205; SP 800-208;
NIST IR 8547 (transition timeline: quantum-vulnerable public-key algorithms
deprecated after 2030, disallowed after 2035); SP 800-131A; SP 800-57 Part 1;
SP 800-52 for TLS. The dates live in the policy file, not in code. **The
exact current status of each document (draft vs final, revision numbers,
status of FN-DSA/FIPS 206 and HQC) must be checked against NIST's site while
writing the policy file**, not taken from memory; the policy file records the
date it was last verified.

**Remediation** is written per context where the scanner knows the context:
e.g. an nginx finding suggests the `ssl_ecdh_curve` line and the OpenSSL
version it needs; an sshd finding suggests the `KexAlgorithms` line and
minimum OpenSSH version; a Go source finding points at `crypto/mlkem` and the
Go version that enables hybrid TLS by default; a certificate finding explains
that public CAs do not yet issue PQ certificates and recommends shorter
lifetimes and automated issuance so the swap is cheap later. Where no good
fix exists yet, the guidance says so.

### CBOM

CycloneDX 1.6 JSON using `cryptographic-asset` components with
`cryptoProperties` (`algorithm`, `certificate`, `related-crypto-material`,
`protocol`), `evidence.occurrences` for locations, and `pqcaudit:*` properties
for fields CycloneDX has no slot for (confidence, scanner, quantum status).
Libraries are ordinary `library` components. The CBOM holds the inventory
only; findings are a separate output, so the CBOM stays policy-neutral and
re-evaluable. `evaluate` reads any CycloneDX 1.6 CBOM and maps algorithm names
through the catalog's aliases.

### Reports

- `table` — findings grouped by severity, then a summary line of counts by
  quantum status and a list of scan gaps.
- `json` — stable schema: tool/policy version, targets, summary, findings,
  scan errors and gaps.
- `sarif` — 2.1.0, one rule per policy rule, file locations where they exist,
  logical locations for endpoints and Kubernetes objects.
- `markdown` — a shareable report: summary, findings by severity with
  remediation, inventory appendix, what was not covered.

## Constraints

- Go 1.27 (installed). Pure Go, `CGO_ENABLED=0`.
- Dependencies kept to: cobra, client-go, cyclonedx-go, yaml.v3,
  golang.org/x/crypto (SSH key parsing). Anything further needs a reason.
- Must be safe on a production host: bounded memory, bounded concurrency,
  read-only.

## Testing

- Unit tests per detector with fixtures generated in the test (certs and keys
  are created at test time, none checked in).
- TLS probe against in-process TLS servers configured with specific versions
  and groups.
- Kubernetes scanner against client-go fake clientsets.
- Policy: table-driven tests asserting status and severity for a matrix of
  assets; a test that every rule has references and remediation text and that
  every catalog alias is unique.
- Golden-file tests for each report format and for CBOM output; CBOM
  round-trips through encode → decode → evaluate with identical findings.
- One end-to-end test that scans a fixture tree and checks the findings.

## Decisions added after design review (author's calls)

These settle gaps a reviewer found. Where they differ from text above, these
win.

1. **NIST approval is a second axis.** Each catalog entry has a quantum
   `status` and a separate `nist` field: `approved`, `deprecated`,
   `disallowed`, `pending` (selected, standard not published: FN-DSA, HQC) or
   `not-approved` (ChaCha20-Poly1305, BLAKE2, sntrup761, pre-standard
   Kyber/Dilithium). Rules can match on either. Both are written to the CBOM
   and shown in reports.
2. **Unknown usage and low confidence.** A quantum-vulnerable asset whose
   usage is unknown (a key on disk, a source match) is `medium`. Any finding
   from a `low`-confidence asset is capped at `medium`, so a regex hit on
   `hashlib.md5` cannot fail a `--fail-on high` build by itself.
3. **One finding = one rule matched on one deduplicated asset**, carrying all
   of that asset's locations. Rules belong to a `class`; per asset, only the
   first matching rule in each class fires, so rules are ordered most specific
   first. The table and markdown reports group findings by rule. Signature
   hash rules skip self-signed certificates (a root's self-signature is not a
   security control). The "valid past the disallow date" escalation applies to
   certificates only; keys have no validity period.
4. **`--policy FILE` is an overlay**, not a replacement: one YAML file with
   optional `timeline`, `algorithms` (merged by name), `rules` (merged by id)
   and `disable` (rule ids). Rule ids are stable. There is no `--profile` flag
   in v1; the policy file just records `profile: nist`. Source-detection rules
   are embedded only.
5. **AES-128 and other ≥128-bit symmetric primitives are reported as
   informational**, not low: IR 8547 states they meet at least PQ security
   category 1. The `quantum-weakened` status is dropped; the catalog records a
   `category` (1–5) instead.

## Standards status verified on 2026-12-03

From the final NIST IR 8547 (published 2026-10-27), read directly:

- All quantum-vulnerable signature algorithms (ECDSA, EdDSA, RSA) and key
  establishment schemes (FFDH/MQV, ECDH/MQV, RSA) at ≥ 112 bits classical
  strength: **deprecated after 2030, disallowed after 2035**.
- ML-KEM (FIPS 203) is the only approved PQ key-establishment scheme;
  ML-KEM-768 is the recommended default. HQC is selected but not yet
  published.
- Approved PQ signatures: ML-DSA (FIPS 204), SLH-DSA (FIPS 205), LMS/HSS and
  XMSS/XMSS^MT (SP 800-208). FN-DSA is not in the approved table.
- A hybrid key establishment is acceptable when at least one component is an
  approved scheme (see SP 800-227).
- Symmetric primitives with ≥ 128-bit classical strength meet at least
  category 1. 112-bit symmetric standards are disallowed in 2030. SHA-1 is
  deprecated and disallowed in FIPS-validated modules after 2030.
- US federal high-value/high-impact systems: PQ key establishment by
  2030-12-31 (OMB M-26-15, EO 14412); the NIST press release gives 2031 for
  signatures.

Not confirmed: SP 800-131A Rev. 3 appears to still be a draft (Rev. 2 is the
latest final found); FIPS 206 and the HQC standard have no confirmed
publication. The policy treats both algorithms as `pending`.

## Left to the builder

- Exact Go type shapes and package-internal structure.
- The regular expressions and the initial rule set for each language; aim for
  the commonly used standard-library and top third-party crypto APIs rather
  than exhaustiveness.
- Wording of remediation text, provided each fix is checked against the
  relevant project's documentation.
- Table layout and markdown report styling.
- README, CI workflow, release packaging (goreleaser) — included in v1 at
  minimal level.
