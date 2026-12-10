# Quantum-Safe TLS Checker

**A free, open-source post-quantum cryptography (PQC) readiness scanner for websites and TLS endpoints.** It checks whether a site's RSA-2048 or ECC certificate can be broken today or by a future quantum computer. It also checks whether the site uses hybrid ML-KEM (Kyber) key exchange, whether it is exposed to "harvest now, decrypt later" attacks, and when to migrate to quantum-safe cryptography under NIST's 2030/2035 deadlines.

`pqc_tls_check.py` checks TLS endpoints and answers two questions:

1. **Can the site's RSA-2048 (or ECC) key be broken?**
   - *Classically, today:* no. RSA-2048 gives about 112-bit security, and the largest RSA modulus ever factored publicly is 829 bits. RSA below 2048 bits is flagged CRITICAL.
   - *By a quantum computer:* yes, eventually. Shor's algorithm breaks RSA and ECC of any size on a cryptographically relevant quantum computer (CRQC). None exists today.
2. **Should the owner migrate to post-quantum cryptography (PQC), and how urgently?**
   - Is the key exchange already hybrid ML-KEM (`X25519MLKEM768` and similar)? If not, traffic recorded today can be decrypted once a CRQC exists ("harvest now, decrypt later"). This is the urgent part.
   - Does the server still accept static-RSA key transport? Then breaking or stealing the key exposes every recorded session.
   - **Mosca's inequality:** if data shelf life + migration time > years until a CRQC exists, the migration is already late.

The script only performs ordinary TLS handshakes, the same as a browser does. It does not attack anything.

## Requirements

- Python 3.9+ (standard library only)
- An OpenSSL **3.5+** CLI for the ML-KEM probe. On macOS, `/usr/bin/openssl` is LibreSSL and has no ML-KEM, so use `brew install openssl` instead. The script picks a suitable binary automatically, or you can pass `--openssl PATH`.
- `openpyxl`, only for `--xlsx`

## Usage

```bash
python3 pqc_tls_check.py example.com
python3 pqc_tls_check.py https://shop.example.com/login api.example.com:8443 [2001:db8::1]:443
python3 pqc_tls_check.py -f targets.txt --xlsx pqc_report.xlsx --json pqc.json --csv pqc.csv

# Tune Mosca's inequality to the data being protected:
python3 pqc_tls_check.py -f targets.txt --data-years 25 --migration-years 4 --crqc-year 2033
```

| Option | Default | Meaning |
|---|---|---|
| `--data-years` | 10 | How long the data must stay confidential |
| `--migration-years` | 5 | How long your PQC migration will take |
| `--crqc-year` | 2035 | Assumed year a CRQC exists. This is an assumption, not a fact; 2035 is the NIST disallow date. |
| `--timeout` | 15 | Seconds per handshake |
| `--workers` | 8 | Parallel targets (max 32) |
| `--max-targets` | 500 | Safety cap on the size of the target list |

Exit code: `0` if every target is MEDIUM or lower, `1` if any target is HIGH or CRITICAL, `2` for usage errors.

## Example output: 24 retail banking websites, anonymised (10 Dec 2026)

Here is a real run against 24 public websites of 16 retail banks and lenders. The results are anonymised: each organisation appears as `bank-a` to `bank-p` under the reserved `.example` domain.

```bash
python3 pqc_tls_check.py -f targets.txt --xlsx reports/example_banks_pqc_2026-12-10.xlsx --json reports/example_banks_pqc_2026-12-10.json
```

| Target | Overall | TLS | Key exchange | PQ | Static RSA | Leaf certificate | Note |
|---|---|---|---|---|---|---|---|
| online.bank-b.example:443 | CRITICAL | TLSv1.3 | X25519MLKEM768 | yes | **yes** | RSA 2048 |  |
| www.bank-b.example:443 | CRITICAL | TLSv1.3 | X25519MLKEM768 | yes | **yes** | RSA 2048 |  |
| www.bank-f.example:443 | CRITICAL | TLSv1.3 | X25519MLKEM768 | yes | **yes** | RSA 2048 |  |
| www.bank-k.example:443 | CRITICAL | TLSv1.3 | X25519MLKEM768 | yes | **yes** | RSA 2048 |  |
| www.bank-n.example:443 | CRITICAL | TLSv1.3 | X25519MLKEM768 | yes | **yes** | RSA 2048 |  |
| app.bank-h.example:443 | HIGH | TLSv1.3 | X25519 | no | no | RSA 2048 |  |
| online.bank-d.example:443 | HIGH | TLSv1.2 | ECDH prime256v1 | no | no | RSA 2048 |  |
| www.bank-i.example:443 | HIGH | TLSv1.3 | X25519 | no | no | RSA 2048 |  |
| app.bank-a.example:443 | MEDIUM | TLSv1.3 | X25519MLKEM768 | yes | no | RSA 2048 |  |
| app.bank-e.example:443 | MEDIUM | TLSv1.3 | X25519MLKEM768 | yes | no | RSA 2048 |  |
| online.bank-j.example:443 | MEDIUM | TLSv1.3 | X25519MLKEM768 | yes | no | RSA 2048 |  |
| online.bank-m.example:443 | MEDIUM | TLSv1.3 | X25519MLKEM768 | yes | no | RSA 2048 |  |
| www.bank-a.example:443 | MEDIUM | TLSv1.3 | X25519MLKEM768 | yes | no | EC (prime256v1) 256 |  |
| www.bank-c.example:443 | MEDIUM | TLSv1.3 | X25519MLKEM768 | yes | no | EC (prime256v1) 256 |  |
| www.bank-d.example:443 | MEDIUM | TLSv1.3 | X25519MLKEM768 | yes | no | RSA 2048 |  |
| www.bank-e.example:443 | MEDIUM | TLSv1.3 | X25519MLKEM768 | yes | no | RSA 2048 |  |
| www.bank-g.example:443 | MEDIUM | TLSv1.3 | X25519MLKEM768 | yes | no | EC (prime256v1) 256 |  |
| www.bank-h.example:443 | MEDIUM | TLSv1.3 | X25519MLKEM768 | yes | no | RSA 2048 |  |
| www.bank-j.example:443 | MEDIUM | TLSv1.3 | X25519MLKEM768 | yes | no | RSA 2048 |  |
| www.bank-l.example:443 | MEDIUM | TLSv1.3 | X25519MLKEM768 | yes | no | RSA 2048 |  |
| www.bank-m.example:443 | MEDIUM | TLSv1.3 | X25519MLKEM768 | yes | no | RSA 2048 |  |
| www.bank-o.example:443 | MEDIUM | TLSv1.3 | X25519MLKEM768 | yes | no | RSA 2048 |  |
| www.bank-p.example:443 | MEDIUM | TLSv1.3 | X25519MLKEM768 | yes | no | RSA 2048 |  |
| online.bank-o.example:443 | INFO | - | - | - | - | - | timeout |

Console output for one target:

```text
online.bank-d.example:443   overall: HIGH
  TLS            : TLSv1.2  ECDHE-RSA-AES128-GCM-SHA256
  Key exchange   : ECDH prime256v1  (PQ: no; PQ supported: False)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Jun 23 23:59:59 2027 GMT
  Static RSA kex : False
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: YES - migrate now: enable hybrid ML-KEM key exchange; then plan certificate migration.
   [HIGH] Key exchange: No post-quantum key exchange
       Negotiated ECDH prime256v1 (TLSv1.2). Recorded traffic can be decrypted later by a quantum computer (harvest-now, decrypt-later).
       -> Enable TLS 1.3 with X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, recent NGINX/Apache/Envoy, Cloudflare/AWS/Akamai edges).
   [HIGH] Strategy: Mosca's inequality fails
       2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035: data sent today may still be sensitive when it becomes decryptable.
       -> Start PQC migration now, key exchange first.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [MEDIUM] Protocol: TLS 1.3 not negotiated
       PQ hybrid key exchange is only standardised for TLS 1.3.
       -> Enable TLS 1.3.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
```

- Full console output for all 24 targets: [docs/EXAMPLE-REPORT.md](docs/EXAMPLE-REPORT.md)
- Excel workbook: [reports/example_banks_pqc_2026-12-10.xlsx](reports/example_banks_pqc_2026-12-10.xlsx)
- JSON: [reports/example_banks_pqc_2026-12-10.json](reports/example_banks_pqc_2026-12-10.json)

> These results are point-in-time and passive: ordinary browser-style handshakes from one network location on 10 Dec 2026. The severity ratings are this tool's heuristic, not a vulnerability assessment or a statement about any organisation. Sites change their configuration often, so recheck before you rely on a result.

## What is probed

| # | Handshake | Tells you |
|---|---|---|
| 1 | Default. The client offers ML-KEM hybrid and classical groups. | Protocol, cipher, negotiated group, certificate chain, verification |
| 2 | TLS 1.3 offering **only** ML-KEM groups (skipped if probe 1 already got one) | Whether the server supports PQ key exchange even if it doesn't prefer it |
| 3 | TLS 1.2 offering **only** static-RSA (kRSA) ciphers | Whether forward secrecy is missing |
| 4 | Only RSA signature algorithms (only when the leaf certificate isn't RSA) | The RSA certificate on dual-certificate (ECDSA + RSA) sites |

## Reading the results

| Finding | Severity | Why |
|---|---|---|
| RSA < 2048 | CRITICAL | Within reach of classical attackers |
| Static RSA key exchange accepted | CRITICAL | No forward secrecy, so one key exposes every recorded session |
| No PQ key exchange | HIGH | Harvest-now, decrypt-later exposure |
| Mosca's inequality fails | HIGH | Data outlives the migration window |
| TLS interception proxy detected | HIGH | Results describe the proxy, not the site |
| Quantum-vulnerable certificate (RSA/ECDSA) | MEDIUM | Must move to ML-DSA before 2035. There is no retroactive risk. |
| TLS 1.3 not negotiated | MEDIUM | PQ hybrids only exist for TLS 1.3 |
| PQ supported but not preferred | LOW | Reorder the server's group preference |
| RSA-2048 certificate | LOW | Safe today; NIST deprecates 112-bit keys after 2030 |

**Recommended order of migration:** (1) turn off static RSA, (2) enable TLS 1.3 with `X25519MLKEM768`, (3) inventory certificates and keep lifetimes short, (4) move to ML-DSA or hybrid certificates once CAs and browsers support them.

## Caveat: TLS-inspection proxies

On a corporate network with SSL inspection, the scanner may be talking to the proxy and not the real site. The script flags a chain whose issuer looks like an inspection or decrypting proxy, checking every probe, not just the first. Proxies can intercept some connections and not others. For authoritative results, scan from a network path without SSL inspection.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The 39 tests cover (full output in [docs/TEST-RESULTS.md](docs/TEST-RESULTS.md)):

- **Unit:** target parsing, handshake parsing, key classification, assessment and Mosca logic, output sanitising.
- **Integration:** real handshakes against local `openssl s_server` instances, including hybrid-PQ, classical with static RSA, PQ supported but not preferred, an ML-DSA certificate, dual ECDSA+RSA certificates, a proxy-style issuer, a closed port, and a non-TLS port.
- **Stress:** 100 targets with 16 workers. Also large and pathological parser inputs (ReDoS-style).
- **Security:** option injection (`-proxy=...`), shell metacharacters, credentials in URLs (never echoed), ANSI and bidi escapes in certificate subjects, and CSV/Excel formula injection.

## Security notes

- No shell is used. `openssl` is called with an argument list, and the hostname is validated against RFC 1123 or `ipaddress`, so a leading `-` (option injection) is rejected.
- Server-controlled text (certificate subjects and issuers) is stripped of control and bidi characters. CSV and Excel cells that start with `= + - @` are prefixed with `'`.
- Output read from each probe is capped, and the timeout, worker count and target count are all bounded.
- `bandit`: no findings apart from the expected low-severity notes on `subprocess` usage.

## Disclaimer and licence

Copyright (c) 2026 Shivraj Mudaliyar. Released under the [Apache License 2.0](LICENSE); see also [NOTICE](NOTICE).

This is a personal project, provided **"as is", without warranty or guarantee of any kind**, express or implied, including fitness for a particular purpose. It is not affiliated with, endorsed by or supported by any other organisation.

The tool only makes standard TLS handshakes, the same as any browser. Results describe what one client saw at one moment. They are not a security audit, and a good rating does not mean a system is secure. Use it on systems you are entitled to assess, and at your own risk.
