# Example report: 24 retail banking websites, anonymised (10 December 2026)

This is the output of a real run of `pqc_tls_check.py` against 24 public websites of 16 retail banks and lenders. It shows what the tool reports and how to read it.

**The results are anonymised.** Each organisation is shown as `bank-a` to `bank-p` under the reserved `.example` domain, and certificate subjects are reduced to that placeholder name. The point is to show the tool's output, not to rate any particular organisation.

Command used:

```bash
python3 pqc_tls_check.py --no-color -f targets.txt --timeout 20 \
    --xlsx reports/example_banks_pqc_2026-12-10.xlsx --json reports/example_banks_pqc_2026-12-10.json
```

The defaults were used: a 10-year data life, a 5-year migration and an assumed quantum computer by 2035.

> **Point-in-time and passive.** The scan made only the ordinary TLS handshakes a browser makes, on 10 December 2026, from one network location. Large sites serve different configurations from different regions and change them often. The severity ratings are this tool's own heuristic, not a vulnerability assessment or a statement about any organisation's security. Recheck before you rely on any result.

## Summary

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

`online.bank-o.example` resolved in DNS, but nothing answered on port 443. It may not be the real online-banking host.

How to read the columns:
- **PQ:** the default handshake negotiated hybrid post-quantum key exchange (ML-KEM).
- **Static RSA:** the server still accepts TLS 1.2 RSA key transport, which has no forward secrecy.

## Files

- [`reports/example_banks_pqc_2026-12-10.xlsx`](../reports/example_banks_pqc_2026-12-10.xlsx): Excel workbook with Summary, Findings, Chain and Method sheets
- [`reports/example_banks_pqc_2026-12-10.json`](../reports/example_banks_pqc_2026-12-10.json): full machine-readable results

## Full console output

```text
==============================================================================
app.bank-a.example:443   overall: MEDIUM
  TLS            : TLSv1.3  TLS_AES_128_GCM_SHA256
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Mar 23 23:59:59 2027 GMT
  Static RSA kex : False
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
app.bank-e.example:443   overall: MEDIUM
  TLS            : TLSv1.3  TLS_AES_256_GCM_SHA384
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Feb 14 23:59:59 2027 GMT
  Static RSA kex : False
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
app.bank-h.example:443   overall: HIGH
  TLS            : TLSv1.3  TLS_AES_128_GCM_SHA256
  Key exchange   : X25519  (PQ: no; PQ supported: False)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Apr 27 23:59:59 2027 GMT
  Static RSA kex : False
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: YES - migrate now: enable hybrid ML-KEM key exchange; then plan certificate migration.
   [HIGH] Key exchange: No post-quantum key exchange
       Negotiated X25519 (TLSv1.3). Recorded traffic can be decrypted later by a quantum computer (harvest-now, decrypt-later).
       -> Enable TLS 1.3 with X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, recent NGINX/Apache/Envoy, Cloudflare/AWS/Akamai edges).
   [HIGH] Strategy: Mosca's inequality fails
       2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035: data sent today may still be sensitive when it becomes decryptable.
       -> Start PQC migration now, key exchange first.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
online.bank-b.example:443   overall: CRITICAL
  TLS            : TLSv1.3  TLS_AES_256_GCM_SHA384
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Feb 18 23:59:59 2027 GMT
  Static RSA kex : True
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [CRITICAL] Key exchange: RSA key transport (no forward secrecy)
       Server accepts TLS 1.2 kRSA ciphers. Anyone who later obtains or breaks the RSA private key decrypts ALL recorded sessions.
       -> Disable static-RSA ciphers; ECDHE/ML-KEM only.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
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
==============================================================================
online.bank-j.example:443   overall: MEDIUM
  TLS            : TLSv1.3  TLS_AES_256_GCM_SHA384
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Apr  7 23:59:59 2027 GMT
  Static RSA kex : False
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
online.bank-m.example:443   overall: MEDIUM
  TLS            : TLSv1.3  TLS_AES_256_GCM_SHA384
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Feb 24 23:59:59 2027 GMT
  Static RSA kex : False
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
online.bank-o.example:443   overall: INFO
  error: timeout
==============================================================================
www.bank-a.example:443   overall: MEDIUM
  TLS            : TLSv1.3  TLS_AES_128_GCM_SHA256
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : EC (prime256v1) 256  sig ecdsa-with-SHA384  expires Feb 25 09:08:55 2027 GMT
  Static RSA kex : False
  Break today?   : EC (prime256v1): classically strong (~128-bit security).
  Quantum?       : EC (prime256v1) is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       EC (prime256v1) 256 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
==============================================================================
www.bank-b.example:443   overall: CRITICAL
  TLS            : TLSv1.3  TLS_AES_256_GCM_SHA384
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Feb  7 06:31:00 2027 GMT
  Static RSA kex : True
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [CRITICAL] Key exchange: RSA key transport (no forward secrecy)
       Server accepts TLS 1.2 kRSA ciphers. Anyone who later obtains or breaks the RSA private key decrypts ALL recorded sessions.
       -> Disable static-RSA ciphers; ECDHE/ML-KEM only.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
www.bank-c.example:443   overall: MEDIUM
  TLS            : TLSv1.3  TLS_AES_256_GCM_SHA384
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : EC (prime256v1) 256  sig ecdsa-with-SHA384  expires Feb 28 14:18:48 2027 GMT
  Static RSA kex : False
  Break today?   : EC (prime256v1): classically strong (~128-bit security).
  Quantum?       : EC (prime256v1) is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       EC (prime256v1) 256 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
==============================================================================
www.bank-d.example:443   overall: MEDIUM
  TLS            : TLSv1.3  TLS_AES_256_GCM_SHA384
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Apr 29 23:59:59 2027 GMT
  Static RSA kex : False
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
www.bank-e.example:443   overall: MEDIUM
  TLS            : TLSv1.3  TLS_AES_256_GCM_SHA384
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Feb 14 23:59:59 2027 GMT
  Static RSA kex : False
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
www.bank-f.example:443   overall: CRITICAL
  TLS            : TLSv1.3  TLS_AES_256_GCM_SHA384
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Mar 13 23:59:59 2027 GMT
  Static RSA kex : True
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [CRITICAL] Key exchange: RSA key transport (no forward secrecy)
       Server accepts TLS 1.2 kRSA ciphers. Anyone who later obtains or breaks the RSA private key decrypts ALL recorded sessions.
       -> Disable static-RSA ciphers; ECDHE/ML-KEM only.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
www.bank-g.example:443   overall: MEDIUM
  TLS            : TLSv1.3  TLS_AES_256_GCM_SHA384
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : EC (prime256v1) 256  sig sha256WithRSAEncryption  expires Feb 10 23:59:59 2027 GMT
  Static RSA kex : False
  Break today?   : EC (prime256v1): classically strong (~128-bit security).
  Quantum?       : EC (prime256v1) is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       EC (prime256v1) 256 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
==============================================================================
www.bank-h.example:443   overall: MEDIUM
  TLS            : TLSv1.3  TLS_AES_128_GCM_SHA256
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Feb 25 23:59:59 2027 GMT
  Static RSA kex : False
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
www.bank-i.example:443   overall: HIGH
  TLS            : TLSv1.3  TLS_AES_256_GCM_SHA384
  Key exchange   : X25519  (PQ: no; PQ supported: False)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Feb  3 05:32:59 2027 GMT
  Static RSA kex : False
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: YES - migrate now: enable hybrid ML-KEM key exchange; then plan certificate migration.
   [HIGH] Key exchange: No post-quantum key exchange
       Negotiated X25519 (TLSv1.3). Recorded traffic can be decrypted later by a quantum computer (harvest-now, decrypt-later).
       -> Enable TLS 1.3 with X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, recent NGINX/Apache/Envoy, Cloudflare/AWS/Akamai edges).
   [HIGH] Strategy: Mosca's inequality fails
       2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035: data sent today may still be sensitive when it becomes decryptable.
       -> Start PQC migration now, key exchange first.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
www.bank-j.example:443   overall: MEDIUM
  TLS            : TLSv1.3  TLS_AES_256_GCM_SHA384
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Apr  7 23:59:59 2027 GMT
  Static RSA kex : False
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
www.bank-k.example:443   overall: CRITICAL
  TLS            : TLSv1.3  TLS_AES_256_GCM_SHA384
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Apr 15 23:59:59 2027 GMT
  Static RSA kex : True
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [CRITICAL] Key exchange: RSA key transport (no forward secrecy)
       Server accepts TLS 1.2 kRSA ciphers. Anyone who later obtains or breaks the RSA private key decrypts ALL recorded sessions.
       -> Disable static-RSA ciphers; ECDHE/ML-KEM only.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
www.bank-l.example:443   overall: MEDIUM
  TLS            : TLSv1.3  TLS_AES_128_GCM_SHA256
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Jan 24 14:01:37 2027 GMT
  Static RSA kex : False
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
www.bank-m.example:443   overall: MEDIUM
  TLS            : TLSv1.3  TLS_AES_128_GCM_SHA256
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires May 28 23:59:59 2027 GMT
  Static RSA kex : False
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
www.bank-n.example:443   overall: CRITICAL
  TLS            : TLSv1.3  TLS_AES_256_GCM_SHA384
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Apr 24 23:59:59 2027 GMT
  Static RSA kex : True
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [CRITICAL] Key exchange: RSA key transport (no forward secrecy)
       Server accepts TLS 1.2 kRSA ciphers. Anyone who later obtains or breaks the RSA private key decrypts ALL recorded sessions.
       -> Disable static-RSA ciphers; ECDHE/ML-KEM only.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
www.bank-o.example:443   overall: MEDIUM
  TLS            : TLSv1.3  TLS_AES_256_GCM_SHA384
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Apr 23 23:59:59 2027 GMT
  Static RSA kex : False
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
www.bank-p.example:443   overall: MEDIUM
  TLS            : TLSv1.3  TLS_AES_256_GCM_SHA384
  Key exchange   : X25519MLKEM768  (PQ: yes; PQ supported: True)
  Certificate    : RSA 2048  sig sha256WithRSAEncryption  expires Apr 23 23:59:59 2027 GMT
  Static RSA kex : False
  Break today?   : RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
  Quantum?       : RSA is breakable by a cryptographically relevant quantum computer (Shor). None exists today.
  Mosca          : 2026 + 10y data life + 5y migration = 2041 > assumed CRQC 2035
  Migrate to PQC?: Key exchange already PQ-safe. Plan certificate migration (ML-DSA) before 2035.
   [MEDIUM] Certificate: Quantum-vulnerable signature algorithm
       RSA 2048 bit; NIST plans to disallow quantum-vulnerable signatures by 2035. Authentication is only at risk once a CRQC exists (no retroactive risk).
       -> Inventory certificates; track CA/browser ML-DSA support; keep certificate lifetimes short so the switch is a routine renewal.
   [LOW] Certificate: Certificate key strength (classical)
       RSA-2048: NOT breakable with any known classical method (~112-bit security; largest public factoring is 829 bits). NIST deprecates 112-bit keys after 2030.
       -> Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA or hybrid certificates once CAs/browsers support them.
==============================================================================
Summary: CRITICAL=5, HIGH=3, MEDIUM=15, INFO=1
```
