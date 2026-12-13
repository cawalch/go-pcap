# Changelog

## Unreleased

## [v0.3.0](https://github.com/cawalch/go-pcap/releases/tag/v0.3.0) - 2026-12-13

### Added

- VLAN and VXLAN tenant isolation (`SelectTenant` / `TenantCapture`) across
  flows, DNS, DNS transactions, TLS handshake evidence, HTTP/1, HTTP/2,
  keyed HTTP/1 and HTTP/2 (`AnalyzeKeyedHTTP1`, `AnalyzeKeyedHTTP2`), SMB2
  evidence, QUIC, keyed QUIC (`KeyedQUICWithALPN`, `AnalyzeKeyedQUIC`),
  HTTP/3, DoH, DoQ, DoT, and tenant-scoped DNS-to-cleartext-HTTP/1 linking
  (`DNSHTTP1Links`).
- Caller-owned incremental TCP stream reassembly for live sessions
  (`TCPStreamReassembler`) with explicit byte budgets, stalled-flow eviction
  via `StreamAnomalies`, and an allocation-free in-order fast path.
- Authenticated QUIC ALPN, connection-ID rotation, key updates, client IP
  migration, HTTP/3 transaction evidence, ordinary DNS-over-QUIC exchanges,
  and QUIC protection coverage (`AnalyzeKeyedQUIC`).
- Keyed DNS-over-HTTPS (`DoHTransactions`), paired DNS-over-TLS
  (`AnalyzeDNSOverTLS`), and keyed HTTP/2 TLS opening coverage
  (`AnalyzeKeyedHTTP2`).
- TLS hello, certificate-chain, and SMB command packet attribution
  (`TLSHandshakeEvidence`, `SMB2Evidence`), incomplete keyed TLS coverage
  reporting, and decoded response artifact coverage (`ResponseArtifact`)
  across HTTP/1, keyed HTTP/1, HTTP/2, keyed HTTP/2, and HTTP/3.

### Changed

- Pre-filter seekable TLS, HTTP/1, prior-knowledge HTTP/2, and SMB2
  openings before loading unrelated TCP payloads on large captures.
- Extract shared HPACK and QPACK wire decoding (`internal/hpackwire`),
  deduplicate internal HTTP/TLS coverage and export helpers, measure
  offline ChaCha20-Poly1305 coverage and embedded workload shared reads,
  and condense documentation and Go comments.
- Qualify the coverage matrix with independent traces and tagged Go and
  go-yara consumer tests.

### Platform verification

| Platform | v0.3.0 evidence |
| --- | --- |
| Linux | Go 1.26 and stable race tests. Privileged loopback on AMD64 and 386. |
| macOS | Native tests and datalink discovery with BPF access. |
| Windows | Native tests. Privileged raw capture remains unverified. |

## [v0.2.0](https://github.com/cawalch/go-pcap/releases/tag/v0.2.0) - 2026-11-26

### Added

- Bounded unicast DNS pairing, keyed DoT, and an HTTP/2 DoH helper.
- Interface-scoped TCP openings and UDP fragment grouping.
- TLS 1.2 AES-CBC, TLS 1.3 early data and key updates, and observed-name
  comparison. QUIC v1 and v2 1-RTT decryption and directional stream framing.
- Cleartext and keyed HTTP/1 and HTTP/2 evidence and packet-only exports.
  Keyed exports retain ciphertext and require separate keys.
- LDAP, LDAPS, DCE/RPC, and additional Kerberos metadata. Additional link
  types, checksum observations, and flow and neighbor diagnostics.
- Live interface discovery, numeric IPv4 BPF filters, and bounded gzip
  staging.

### Fixed

- Stop TLS, SMB, RDP, and SSH parsing at known TCP sequence gaps.
- Improve PcapNG timestamp and process attribution, legacy Packet Blocks,
  selected captures, and Linux capture buffer handling.
- Bound TLS, QUIC, and HTTP scan work.
  [Limits and partial results](docs/compatibility.md#limits-and-errors)

### Platform verification

| Platform | v0.2.0 evidence |
| --- | --- |
| Linux | Go 1.26 and stable race tests. Privileged loopback on AMD64 and 386. |
| macOS | Native tests and datalink discovery with BPF access. |
| Windows | Native tests. Privileged raw capture remains unverified. |

## [v0.1.1](https://github.com/cawalch/go-pcap/releases/tag/v0.1.1) - 2026-11-23

Packages [third-party notices](NOTICE) and uses GitHub-hosted PR checks.
The library API and implementation match v0.1.0.

## [v0.1.0](https://github.com/cawalch/go-pcap/releases/tag/v0.1.0) - 2026-11-23

### Fixed

- Resolve PcapNG interfaces per section and preserve byte counts across
  ReaderAt flow scans.
- Reassemble reordered TCP segments and reject overlapping IPv6 fragments.
- Match TCP fingerprint padding and half-RTT reference rounding.

### Added

- Pure-Go PCAP and PcapNG reading, writing, iteration, and flow export.
- Frame decoding, TCP stream reassembly, and protocol capture scans.
- TLS and QUIC Initial analysis, supported offline TLS decryption, and
  HTTP and WebSocket parsing. JA4+ and HASSH fingerprints.
- Live capture backends for Linux, macOS, and Windows.

### Platform verification

Linux passed native, 386, and privileged loopback tests. macOS passed
native tests without BPF access. Windows AMD64 cross-compiled.
[Release CI](https://github.com/cawalch/go-pcap/actions/runs/45246663064)
