#!/usr/bin/env python3
# Copyright (c) 2026 Shivraj Mudaliyar. SPDX-License-Identifier: Apache-2.0. Provided "as is", without warranty (see LICENSE).
"""
pqc_tls_check.py - TLS quantum-readiness checker.

For each target (host[:port] or https:// URL) it answers two questions:

  1. Can the site's RSA-2048 (or other) key be broken?
       - classically, today            -> key-size assessment
       - by a future quantum computer  -> algorithm assessment (Shor)
  2. Should the owner migrate to post-quantum cryptography, and how urgently?
       - is the key exchange already hybrid PQ (ML-KEM)?
       - is "harvest-now, decrypt-later" exposure present?
       - Mosca's inequality: data-shelf-life + migration-time vs. CRQC arrival

Nothing here attempts to break anything. The script only performs ordinary
TLS handshakes (like a browser does) and reads what the server offers.

Requires: Python 3.9+, and an OpenSSL 3.5+ CLI (ML-KEM support) for the PQ
probe. Pure standard library; --xlsx needs openpyxl (optional).
"""
from __future__ import annotations

import argparse
import csv
import datetime as _dt
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

VERSION = "1.0.0"

# --------------------------------------------------------------------------
# Reference data (sources: NIST IR 8547 draft, NIST SP 800-57 Pt1 r5,
# FIPS 203/204/205, NSA CNSA 2.0). Kept as data so it can be updated.
# --------------------------------------------------------------------------
# Preferred order; filtered at runtime to what the local OpenSSL accepts.
PQ_GROUPS = [
    "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
    "X448MLKEM1024", "MLKEM768", "MLKEM1024", "MLKEM512",
]
PQ_GROUP_RE = re.compile(r"MLKEM|KYBER", re.I)
PQ_SIG_RE = re.compile(r"ML-?DSA|SLH-?DSA|FALCON|FN-?DSA", re.I)

NIST_RSA2048_DEPRECATED = 2030   # 112-bit security deprecated after 2030
NIST_QV_DISALLOWED = 2035        # quantum-vulnerable public key disallowed

# Issuer keywords typical of TLS-inspection / decrypting proxies.
INTERCEPT_RE = re.compile(
    r"inspection|forward[ -]?trust|decrypt|zscaler|netskope|blue ?coat|"
    r"fortinet|fortigate|palo ?alto|sophos|mcafee web|websense|forcepoint|"
    r"cisco umbrella|check ?point|barracuda|untangle|mitmproxy|burp|charles proxy|"
    r"fiddler|squid", re.I)

RSA_SIGALGS = ("rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:"
               "rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512")

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

MAX_OUTPUT = 512 * 1024          # cap on parsed s_client output per probe
MAX_TARGETS_DEFAULT = 500

HOST_LABEL = r"(?!-)[A-Za-z0-9_-]{1,63}(?<!-)"
HOST_RE = re.compile(rf"^(?:{HOST_LABEL}\.)*{HOST_LABEL}\.?$")
_CTRL_RE = re.compile("[\\x00-\\x08\\x0b-\\x1f\\x7f-\\x9f\\u202a-\\u202e\\u2066-\\u2069]")


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------
@dataclass
class CertInfo:
    depth: int
    subject: str = ""
    issuer: str = ""
    key_type: str = ""
    key_bits: int = 0
    sig_alg: str = ""
    not_after: str = ""


@dataclass
class Finding:
    severity: str
    area: str
    title: str
    detail: str
    recommendation: str


@dataclass
class Result:
    target: str
    host: str
    port: int
    reachable: bool = False
    error: str = ""
    protocol: str = ""
    cipher: str = ""
    kex_group: str = ""
    kex_is_pq: bool = False
    pq_supported: Optional[bool] = None
    pq_group_accepted: str = ""
    rsa_kex_supported: Optional[bool] = None
    verify: str = ""
    interception_suspected: bool = False
    chain: List[CertInfo] = field(default_factory=list)
    rsa_cert: Optional[CertInfo] = None      # second (RSA) cert on dual-cert sites
    classical_verdict: str = ""
    quantum_verdict: str = ""
    migrate_verdict: str = ""
    mosca: str = ""
    overall: str = "INFO"
    findings: List[Finding] = field(default_factory=list)


# --------------------------------------------------------------------------
# Input handling
# --------------------------------------------------------------------------
def sanitize(text: str, limit: int = 300) -> str:
    """Strip control / bidi characters from server-supplied text."""
    text = _CTRL_RE.sub("?", text or "")
    return text if len(text) <= limit else text[: limit - 3] + "..."


def parse_target(raw: str) -> Tuple[str, int]:
    """Return (host, port). Raise ValueError on anything that is not a plain
    hostname / IP address and port. Hostnames never reach a shell, but they do
    reach openssl's argv, so a leading '-' (option injection) is refused."""
    s = (raw or "").strip()
    if not s or len(s) > 300:
        raise ValueError("empty or over-long target")
    if "://" in s:
        u = urlsplit(s)
        if u.scheme.lower() not in ("https", "http", "tls", "ssl"):
            raise ValueError(f"unsupported scheme '{u.scheme}'")
        if u.username or u.password:
            raise ValueError("credentials in URL are not accepted")
        host = u.hostname or ""
        try:
            port = u.port or 443
        except ValueError as exc:
            raise ValueError(f"bad port: {exc}") from None
    elif s.startswith("["):
        m = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?", s)
        if not m:
            raise ValueError("bad bracketed IPv6 target")
        host, port = m.group(1), int(m.group(2) or 443)
    elif s.count(":") > 1:                          # bare IPv6
        host, port = s, 443
    else:
        host, _, p = s.partition(":")
        if p and not p.isdigit():
            raise ValueError("port must be numeric")
        port = int(p) if p else 443
    if not 1 <= port <= 65535:
        raise ValueError("port out of range")
    try:
        ipaddress.ip_address(host)
        return host, port
    except ValueError:
        pass
    if host.startswith("-") or not HOST_RE.match(host) or len(host) > 253:
        raise ValueError(f"invalid hostname '{sanitize(host, 60)}'")
    return host.rstrip(".").lower(), port


def load_targets(args) -> List[str]:
    items = list(args.targets or [])
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if line:
                    items.append(line)
    seen, out = set(), []
    for t in items:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out


# --------------------------------------------------------------------------
# OpenSSL driver
# --------------------------------------------------------------------------
def find_openssl(explicit: Optional[str]) -> Tuple[str, List[str]]:
    """Return (path, pq_groups). pq_groups is the subset of PQ_GROUPS the binary
    can offer in TLS (empty if none). Prefers a binary that knows ML-KEM."""
    candidates = [explicit] if explicit else []
    candidates += [shutil.which("openssl"), "/opt/homebrew/bin/openssl",
                   "/usr/local/bin/openssl", "/usr/bin/openssl"]
    first = None
    for c in candidates:
        if not c or not os.path.isfile(c) or not os.access(c, os.X_OK):
            continue
        first = first or c
        try:
            out = subprocess.run([c, "list", "-tls-groups"], capture_output=True,
                                 text=True, timeout=10, stdin=subprocess.DEVNULL).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        known = {g.strip().lower() for g in re.split(r"[:\s]+", out) if g.strip()}
        groups = [g for g in PQ_GROUPS if g.lower() in known]
        if groups or explicit:
            return c, groups
    if not first:
        raise SystemExit("error: no openssl binary found (install OpenSSL 3.5+)")
    return first, []


def s_client(openssl: str, host: str, port: int, extra: List[str],
             timeout: float) -> Tuple[int, str]:
    connect = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    argv = [openssl, "s_client", "-connect", connect, "-showcerts"]
    try:
        ipaddress.ip_address(host)
    except ValueError:
        argv += ["-servername", host]
    argv += extra
    try:
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=timeout, env={**os.environ, "LC_ALL": "C"})
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    out = (p.stdout[:MAX_OUTPUT] + b"\n" + p.stderr[:MAX_OUTPUT]).decode("utf-8", "replace")
    return p.returncode, out


# --------------------------------------------------------------------------
# Parsing (pure functions - unit tested)
# --------------------------------------------------------------------------
_CIPHER_RE = re.compile(r"^New, (\S+), Cipher is (\S+)", re.M)
_GROUP_RE = re.compile(r"^Negotiated TLS1\.3 group: (\S+)", re.M)
_TEMPKEY_RE = re.compile(r"^(?:Peer|Server) Temp Key: ([^,\n]+)(?:, ([A-Za-z][\w-]*))?", re.M)
_VERIFY_RE = re.compile(r"^[ \t]*Verify return code: (\d+) \(([^)]*)\)", re.M)
_CHAIN_S_RE = re.compile(r"^\s*(\d+) s:(.*)$")
_CHAIN_I_RE = re.compile(r"^\s+i:(.*)$")
_CHAIN_A_RE = re.compile(r"^\s+a:PKEY: ([^,;]+)(?:, (?:\((\S+)\)|(\d+) \(bit\)))?; sigalg: (\S+)")
_CHAIN_V_RE = re.compile(r"NotAfter: (.+?)\s*$")
_EC_BITS = {"prime256v1": 256, "secp256r1": 256, "secp384r1": 384, "secp521r1": 521}


_ERR_HINTS = [("Connection refused", "connection refused"),
              ("timed out", "connection timed out"),
              ("Name or service not known", "DNS lookup failed"),
              ("nodename nor servname", "DNS lookup failed"),
              ("No address associated", "DNS lookup failed"),
              ("Network is unreachable", "network unreachable"),
              ("alert handshake failure", "TLS handshake failure (no common cipher/group)"),
              ("alert protocol version", "TLS protocol version mismatch"),
              ("wrong version number", "not a TLS service on this port"),
              ("unexpected eof", "connection closed during handshake")]


def summarize_error(out: str, rc: int) -> str:
    for needle, text in _ERR_HINTS:
        if needle.lower() in out.lower():
            return text
    line = next((l for l in out.splitlines() if "error" in l.lower()), "")
    return sanitize(line.split(":")[-1].strip() or f"openssl rc={rc}", 160)


def handshake_ok(out: str) -> bool:
    m = _CIPHER_RE.search(out)
    return bool(m and m.group(2) != "(NONE)")


def parse_handshake(out: str) -> dict:
    d = {"protocol": "", "cipher": "", "group": "", "verify": "", "chain": []}
    m = _CIPHER_RE.search(out)
    if m and m.group(2) != "(NONE)":
        d["protocol"], d["cipher"] = m.group(1), m.group(2)
    m = _GROUP_RE.search(out)
    if m:
        d["group"] = m.group(1)
    if not d["group"]:
        m = _TEMPKEY_RE.search(out)
        if m:
            d["group"] = " ".join(x.strip() for x in m.groups() if x)
    m = _VERIFY_RE.search(out)
    if m:
        d["verify"] = "ok" if m.group(1) == "0" else f"{m.group(1)} ({m.group(2)})"
    cur = None
    for line in out.splitlines():
        ms = _CHAIN_S_RE.match(line)
        if ms:
            cur = CertInfo(depth=int(ms.group(1)), subject=sanitize(ms.group(2)))
            d["chain"].append(cur)
            continue
        if cur is None:
            continue
        mi = _CHAIN_I_RE.match(line)
        if mi:
            cur.issuer = sanitize(mi.group(1))
            continue
        ma = _CHAIN_A_RE.match(line)
        if ma:
            cur.key_type = sanitize(ma.group(1).strip(), 40)
            if ma.group(3):
                cur.key_bits = int(ma.group(3))
            elif ma.group(2):
                cur.key_bits = _EC_BITS.get(ma.group(2), 0)
                cur.key_type += f" ({sanitize(ma.group(2), 30)})"
            cur.sig_alg = sanitize(ma.group(4), 60)
            continue
        mv = _CHAIN_V_RE.search(line)
        if mv and line.lstrip().startswith("v:"):
            cur.not_after = sanitize(mv.group(1), 40)
        if line.startswith("---"):
            cur = None
    return d


# --------------------------------------------------------------------------
# Assessment (pure function - unit tested)
# --------------------------------------------------------------------------
def classify_key(kt: str, bits: int) -> Tuple[str, str]:
    """(classical_severity, text) for a certificate public key."""
    k = kt.upper()
    if PQ_SIG_RE.search(k):
        return "INFO", f"{kt}: post-quantum signature key (FIPS 204/205)."
    if k.startswith("RSA") or k.startswith("RSASSA"):
        if bits < 2048:
            return ("CRITICAL", f"RSA-{bits}: below minimum; within reach of "
                    "well-resourced classical attackers (RSA-829 already factored).")
        if bits < 3072:
            return ("LOW", f"RSA-{bits}: NOT breakable with any known classical method "
                    f"(~112-bit security; largest public factoring is 829 bits). NIST "
                    f"deprecates 112-bit keys after {NIST_RSA2048_DEPRECATED}.")
        return "INFO", f"RSA-{bits}: classically strong (>=128-bit security)."
    if k.startswith("EC") or "ED25519" in k or "ED448" in k:
        return "INFO", f"{kt}: classically strong (~{max(bits // 2, 128)}-bit security)."
    if k.startswith("DSA"):
        return "HIGH", f"{kt}: DSA is obsolete; replace."
    return "MEDIUM", f"{kt or 'unknown key'}: unrecognised algorithm; review manually."


def assess(r: Result, data_years: int, migration_years: int, crqc_year: int,
           now_year: Optional[int] = None) -> Result:
    now_year = now_year or _dt.date.today().year
    F = r.findings
    if not r.reachable:
        r.overall = "INFO"
        r.classical_verdict = r.quantum_verdict = r.migrate_verdict = "n/a (no handshake)"
        F.append(Finding("INFO", "Connectivity", "Handshake failed", r.error or "unknown",
                         "Check host, port, firewall or proxy."))
        return r

    leaf = r.chain[0] if r.chain else None

    # --- interception
    if r.interception_suspected:
        F.append(Finding("HIGH", "Measurement", "TLS interception proxy detected",
                         f"Chain issuer: {r.chain[-1].issuer if r.chain else '?'}. Results "
                         "describe the proxy, not the real site.",
                         "Re-run from a network path without SSL inspection."))

    # --- classical strength of the certificate key
    if leaf:
        sev, txt = classify_key(leaf.key_type, leaf.key_bits)
        r.classical_verdict = txt
        if sev != "INFO":
            F.append(Finding(sev, "Certificate", "Certificate key strength (classical)",
                             txt, "Use RSA-3072+ or ECDSA P-256/P-384 now; plan ML-DSA "
                             "or hybrid certificates once CAs/browsers support them."))
        quantum_vuln = not PQ_SIG_RE.search(leaf.key_type)
        if quantum_vuln:
            r.quantum_verdict = (f"{leaf.key_type} is breakable by a cryptographically "
                                 "relevant quantum computer (Shor). None exists today.")
            F.append(Finding(
                "MEDIUM" if now_year + 1 < NIST_QV_DISALLOWED else "HIGH",
                "Certificate", "Quantum-vulnerable signature algorithm",
                f"{leaf.key_type} {leaf.key_bits or ''} bit; NIST plans to disallow "
                f"quantum-vulnerable signatures by {NIST_QV_DISALLOWED}. Authentication "
                "is only at risk once a CRQC exists (no retroactive risk).",
                "Inventory certificates; track CA/browser ML-DSA support; keep "
                "certificate lifetimes short so the switch is a routine renewal."))
        else:
            r.quantum_verdict = f"{leaf.key_type}: quantum-resistant signature."
    else:
        r.classical_verdict = r.quantum_verdict = "no certificate parsed"
    if r.rsa_cert:
        sev, txt = classify_key(r.rsa_cert.key_type, r.rsa_cert.key_bits)
        r.classical_verdict += f" | Also serves an RSA certificate - {txt}"
        if sev != "INFO":
            F.append(Finding(sev, "Certificate", "RSA certificate key strength (classical)",
                             "Second (RSA) certificate: " + txt,
                             "Use RSA-3072+ for the RSA certificate, or drop it if no "
                             "client still needs RSA."))

    # --- key exchange (the urgent part: harvest-now, decrypt-later)
    r.kex_is_pq = bool(PQ_GROUP_RE.search(r.kex_group))
    if r.kex_is_pq:
        F.append(Finding("INFO", "Key exchange", "Hybrid post-quantum key exchange in use",
                         f"Negotiated {r.kex_group}.",
                         "None; keep it enabled and the TLS library current."))
    elif r.pq_supported:
        F.append(Finding("LOW", "Key exchange", "PQ key exchange supported but not preferred",
                         f"Default negotiated {r.kex_group or r.cipher}; server accepted "
                         f"{r.pq_group_accepted} when offered alone.",
                         "Put X25519MLKEM768 first in the server's group preference."))
    else:
        F.append(Finding("HIGH", "Key exchange", "No post-quantum key exchange",
                         f"Negotiated {r.kex_group or 'non-PQ'} ({r.protocol}). Recorded "
                         "traffic can be decrypted later by a quantum computer "
                         "(harvest-now, decrypt-later).",
                         "Enable TLS 1.3 with X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, "
                         "recent NGINX/Apache/Envoy, Cloudflare/AWS/Akamai edges)."))
    if r.protocol in ("TLSv1", "TLSv1.1", "SSLv3"):
        F.append(Finding("CRITICAL", "Protocol", f"Obsolete protocol {r.protocol}",
                         "Negotiated by default.", "Disable; allow TLS 1.2+ only, prefer 1.3."))
    elif r.protocol == "TLSv1.2":
        F.append(Finding("MEDIUM", "Protocol", "TLS 1.3 not negotiated",
                         "PQ hybrid key exchange is only standardised for TLS 1.3.",
                         "Enable TLS 1.3."))
    if r.rsa_kex_supported:
        F.append(Finding("CRITICAL", "Key exchange", "RSA key transport (no forward secrecy)",
                         "Server accepts TLS 1.2 kRSA ciphers. Anyone who later obtains or "
                         "breaks the RSA private key decrypts ALL recorded sessions.",
                         "Disable static-RSA ciphers; ECDHE/ML-KEM only."))
    if r.verify and r.verify != "ok":
        F.append(Finding("MEDIUM", "Certificate", "Certificate verification failed",
                         r.verify, "Fix the chain / renew the certificate."))

    # --- Mosca's inequality: X + Y > Z  => already late
    x_end = now_year + data_years + migration_years
    late = x_end > crqc_year
    r.mosca = (f"{now_year} + {data_years}y data life + {migration_years}y migration = "
               f"{x_end} {'>' if late else '<='} assumed CRQC {crqc_year}")
    if late and not r.kex_is_pq:
        F.append(Finding("HIGH", "Strategy", "Mosca's inequality fails",
                         r.mosca + ": data sent today may still be sensitive when it "
                         "becomes decryptable.", "Start PQC migration now, key exchange first."))

    # --- verdicts
    if r.kex_is_pq and leaf and not PQ_SIG_RE.search(leaf.key_type):
        r.migrate_verdict = ("Key exchange already PQ-safe. Plan certificate migration "
                             f"(ML-DSA) before {NIST_QV_DISALLOWED}.")
    elif r.kex_is_pq:
        r.migrate_verdict = "PQ-ready (key exchange and signature)."
    elif late:
        r.migrate_verdict = ("YES - migrate now: enable hybrid ML-KEM key exchange; "
                             "then plan certificate migration.")
    else:
        r.migrate_verdict = ("YES - plan it: enable hybrid ML-KEM key exchange within the "
                             "migration window; certificate migration later.")
    r.overall = max((f.severity for f in F), key=SEVERITY_ORDER.__getitem__, default="INFO")
    F.sort(key=lambda f: -SEVERITY_ORDER[f.severity])
    return r


# --------------------------------------------------------------------------
# Scan one target
# --------------------------------------------------------------------------
def scan(target: str, openssl: str, pq_groups: List[str], timeout: float) -> Result:
    try:
        host, port = parse_target(target)
    except ValueError as exc:
        shown = re.sub(r"//[^/@]*@", "//***@", target or "")   # never echo credentials
        return Result(target=sanitize(shown, 80), host="", port=0, error=f"invalid target: {exc}")
    r = Result(target=f"{host}:{port}", host=host, port=port)

    rc, out = s_client(openssl, host, port, [], timeout)
    if not handshake_ok(out):
        r.error = "timeout" if rc == 124 else summarize_error(out, rc)
        return r
    d = parse_handshake(out)
    r.reachable = True
    r.protocol, r.cipher, r.kex_group, r.verify = d["protocol"], d["cipher"], d["group"], d["verify"]
    r.chain = d["chain"]
    r.interception_suspected = intercepted(r.chain)
    r.kex_is_pq = bool(PQ_GROUP_RE.search(r.kex_group))

    if r.kex_is_pq:
        r.pq_supported, r.pq_group_accepted = True, r.kex_group
    elif pq_groups:
        _, pout = s_client(openssl, host, port,
                           ["-tls1_3", "-groups", ":".join(pq_groups)], timeout)
        pd = parse_handshake(pout)
        r.interception_suspected |= intercepted(pd["chain"])
        r.pq_supported = bool(pd["cipher"] and PQ_GROUP_RE.search(pd["group"]))
        r.pq_group_accepted = pd["group"] if r.pq_supported else ""

    _, kout = s_client(openssl, host, port,
                       ["-tls1_2", "-cipher", "kRSA:@SECLEVEL=0"], timeout)
    kd = parse_handshake(kout)
    r.interception_suspected |= intercepted(kd["chain"])
    r.rsa_kex_supported = bool(kd["cipher"]) and not re.search(r"DHE|ECDHE", kd["cipher"])

    # Dual-certificate sites (ECDSA + RSA): fetch the RSA one too, since that is
    # the key the "can RSA-2048 be broken" question is about.
    leaf = r.chain[0] if r.chain else None
    if leaf and not leaf.key_type.upper().startswith("RSA"):
        _, aout = s_client(openssl, host, port, ["-sigalgs", RSA_SIGALGS], timeout)
        ad = parse_handshake(aout)
        r.interception_suspected |= intercepted(ad["chain"])
        if ad["cipher"] and ad["chain"] and ad["chain"][0].key_type.upper().startswith("RSA"):
            r.rsa_cert = ad["chain"][0]
    return r


def intercepted(chain: List[CertInfo]) -> bool:
    return any(INTERCEPT_RE.search(c.issuer + " " + c.subject) for c in chain)


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------
def csv_safe(v) -> str:
    s = sanitize(str(v), 2000)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


SUMMARY_COLS = ["target", "overall", "protocol", "cipher", "kex_group", "kex_is_pq",
                "pq_supported", "rsa_kex_supported", "leaf_key", "leaf_sig_alg",
                "leaf_not_after", "rsa_cert", "verify", "interception_suspected",
                "classical_verdict", "quantum_verdict", "migrate_verdict", "mosca", "error"]


def summary_row(r: Result) -> dict:
    leaf = r.chain[0] if r.chain else CertInfo(depth=0)
    row = {k: getattr(r, k, "") for k in SUMMARY_COLS}
    row["leaf_key"] = f"{leaf.key_type} {leaf.key_bits or ''}".strip()
    row["leaf_sig_alg"], row["leaf_not_after"] = leaf.sig_alg, leaf.not_after
    row["rsa_cert"] = (f"{r.rsa_cert.key_type} {r.rsa_cert.key_bits}" if r.rsa_cert else "")
    return row


def write_csv(path: str, results: List[Result]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(SUMMARY_COLS)
        for r in results:
            row = summary_row(r)
            w.writerow([csv_safe(row[c]) for c in SUMMARY_COLS])


def write_xlsx(path: str, results: List[Result]) -> None:
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Alignment, Font, PatternFill
    except ImportError:
        raise SystemExit("error: --xlsx needs openpyxl (pip install openpyxl)")
    fills = {"CRITICAL": "C00000", "HIGH": "FF6600", "MEDIUM": "FFC000",
             "LOW": "92D050", "INFO": "D9E1F2"}
    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    ws.append(SUMMARY_COLS)
    for r in results:
        row = summary_row(r)
        ws.append([csv_safe(row[c]) for c in SUMMARY_COLS])
        ws.cell(ws.max_row, 2).fill = PatternFill("solid", fgColor=fills[r.overall])
    ws2 = wb.create_sheet("Findings")
    ws2.append(["target", "severity", "area", "title", "detail", "recommendation"])
    for r in results:
        for f in r.findings:
            ws2.append([csv_safe(x) for x in (r.target, f.severity, f.area, f.title,
                                              f.detail, f.recommendation)])
            ws2.cell(ws2.max_row, 2).fill = PatternFill("solid", fgColor=fills[f.severity])
    ws3 = wb.create_sheet("Chain")
    ws3.append(["target", "depth", "subject", "issuer", "key_type", "key_bits",
                "sig_alg", "not_after"])
    for r in results:
        for c in r.chain + ([r.rsa_cert] if r.rsa_cert else []):
            ws3.append([csv_safe(x) for x in (r.target, c.depth, c.subject, c.issuer,
                                              c.key_type, c.key_bits, c.sig_alg, c.not_after)])
    ws4 = wb.create_sheet("Method")
    for line in METHOD_NOTES:
        ws4.append([line])
    for sh in (ws, ws2, ws3):
        for cell in sh[1]:
            cell.font = Font(bold=True)
        sh.freeze_panes = "A2"
        for col in sh.columns:
            width = min(max(len(str(c.value or "")) for c in col) + 2, 70)
            sh.column_dimensions[col[0].column_letter].width = width
            for c in col:
                c.alignment = Alignment(wrap_text=True, vertical="top")
    ws4.column_dimensions["A"].width = 120
    wb.save(path)


METHOD_NOTES = [
    "Method: ordinary TLS handshakes with the OpenSSL CLI. No attack traffic is sent.",
    "Probe 1: default handshake (client offers ML-KEM hybrids + classical groups).",
    "Probe 2: TLS 1.3 offering ONLY ML-KEM groups -> does the server support PQ key exchange?",
    "Probe 3: TLS 1.2 offering ONLY static-RSA (kRSA) ciphers -> forward secrecy check.",
    "Probe 4 (non-RSA leaf only): offer only RSA signature algorithms -> finds the RSA "
    "certificate on dual-certificate (ECDSA + RSA) sites.",
    "Classical: RSA-2048 ~112-bit security; largest public factorisation is RSA-250 (829 bits).",
    f"NIST IR 8547 (draft): 112-bit RSA/ECC deprecated after {NIST_RSA2048_DEPRECATED}; "
    f"all quantum-vulnerable public-key algorithms disallowed after {NIST_QV_DISALLOWED}.",
    "Quantum: Shor's algorithm breaks RSA and ECC of any size on a large fault-tolerant "
    "quantum computer (CRQC). No CRQC exists today; arrival date is an assumption.",
    "Key exchange is the urgent part: traffic recorded today can be decrypted once a CRQC "
    "exists (harvest-now, decrypt-later). Certificates/signatures only matter from that day on.",
    "Mosca's inequality: if data-shelf-life + migration-time > years-to-CRQC, start now.",
    "Caveat: a TLS-inspection proxy on the scanning network replaces the real site's "
    "certificate and key exchange; findings then describe the proxy.",
]

_COLOR = {"CRITICAL": "\033[1;41m", "HIGH": "\033[1;31m", "MEDIUM": "\033[33m",
          "LOW": "\033[32m", "INFO": "\033[36m"}


def print_report(results: List[Result], color: bool) -> None:
    def c(sev: str) -> str:
        return f"{_COLOR[sev]}{sev}\033[0m" if color else sev
    for r in results:
        print("=" * 78)
        print(f"{r.target}   overall: {c(r.overall)}")
        if not r.reachable:
            print(f"  error: {r.error}")
            continue
        leaf = r.chain[0] if r.chain else CertInfo(0)
        print(f"  TLS            : {r.protocol}  {r.cipher}")
        print(f"  Key exchange   : {r.kex_group or '?'}  "
              f"(PQ: {'yes' if r.kex_is_pq else 'no'}; "
              f"PQ supported: {'n/a' if r.pq_supported is None else r.pq_supported})")
        print(f"  Certificate    : {leaf.key_type} {leaf.key_bits or ''}  sig {leaf.sig_alg}"
              f"  expires {leaf.not_after}")
        if r.rsa_cert:
            print(f"  RSA cert (2nd) : {r.rsa_cert.key_type} {r.rsa_cert.key_bits}  "
                  f"sig {r.rsa_cert.sig_alg}  expires {r.rsa_cert.not_after}")
        print(f"  Static RSA kex : {r.rsa_kex_supported}")
        if r.interception_suspected:
            print(f"  ** TLS INTERCEPTION SUSPECTED - results describe the proxy **")
        print(f"  Break today?   : {r.classical_verdict}")
        print(f"  Quantum?       : {r.quantum_verdict}")
        print(f"  Mosca          : {r.mosca}")
        print(f"  Migrate to PQC?: {r.migrate_verdict}")
        for f in r.findings:
            if f.severity == "INFO":
                continue
            print(f"   [{c(f.severity)}] {f.area}: {f.title}")
            print(f"       {f.detail}")
            print(f"       -> {f.recommendation}")
    print("=" * 78)
    counts = {}
    for r in results:
        counts[r.overall] = counts.get(r.overall, 0) + 1
    print("Summary: " + ", ".join(f"{k}={counts[k]}" for k in
                                  sorted(counts, key=lambda s: -SEVERITY_ORDER[s])))


# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Check whether TLS endpoints' RSA/ECC can be broken (classically "
                    "today / by a future quantum computer) and whether to migrate to PQC.")
    p.add_argument("targets", nargs="*", help="host, host:port, [ipv6]:port or https:// URL")
    p.add_argument("-f", "--file", help="file with one target per line (# comments)")
    p.add_argument("--data-years", type=int, default=10,
                   help="how long the protected data must stay secret (default 10)")
    p.add_argument("--migration-years", type=int, default=5,
                   help="how long a PQC migration will take you (default 5)")
    p.add_argument("--crqc-year", type=int, default=2035,
                   help="assumed year a cryptographically relevant quantum computer "
                        "exists (default 2035, the NIST deadline; an assumption)")
    p.add_argument("--timeout", type=float, default=15.0, help="per-handshake seconds")
    p.add_argument("--workers", type=int, default=8, help="parallel targets (max 32)")
    p.add_argument("--max-targets", type=int, default=MAX_TARGETS_DEFAULT)
    p.add_argument("--openssl", help="path to an OpenSSL 3.5+ binary")
    p.add_argument("--json", metavar="FILE", help="write full results as JSON")
    p.add_argument("--csv", metavar="FILE", help="write summary as CSV")
    p.add_argument("--xlsx", metavar="FILE", help="write Excel workbook (needs openpyxl)")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("-q", "--quiet", action="store_true", help="no console report")
    p.add_argument("--version", action="version", version=VERSION)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    for name, lo, hi in (("data_years", 0, 100), ("migration_years", 0, 50),
                         ("crqc_year", 2000, 2200), ("workers", 1, 32),
                         ("max_targets", 1, 100000)):
        if not lo <= getattr(args, name) <= hi:
            print(f"error: --{name.replace('_', '-')} must be {lo}..{hi}", file=sys.stderr)
            return 2
    if not 1 <= args.timeout <= 120:
        print("error: --timeout must be 1..120", file=sys.stderr)
        return 2
    targets = load_targets(args)
    if not targets:
        build_parser().print_usage(sys.stderr)
        return 2
    if len(targets) > args.max_targets:
        print(f"error: {len(targets)} targets exceeds --max-targets {args.max_targets}",
              file=sys.stderr)
        return 2
    openssl, pq_groups = find_openssl(args.openssl)
    if not pq_groups:
        print(f"warning: {openssl} lacks ML-KEM; PQ support probe skipped "
              "(install OpenSSL 3.5+)", file=sys.stderr)

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        results = list(ex.map(lambda t: scan(t, openssl, pq_groups, args.timeout), targets))
    for r in results:
        assess(r, args.data_years, args.migration_years, args.crqc_year)

    if not args.quiet:
        print_report(results, color=sys.stdout.isatty() and not args.no_color)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"tool": "pqc_tls_check", "version": VERSION,
                       "generated": _dt.datetime.now().isoformat(timespec="seconds"),
                       "assumptions": {"data_years": args.data_years,
                                       "migration_years": args.migration_years,
                                       "crqc_year": args.crqc_year},
                       "results": [asdict(r) for r in results]}, fh, indent=2)
    if args.csv:
        write_csv(args.csv, results)
    if args.xlsx:
        write_xlsx(args.xlsx, results)
    worst = max((SEVERITY_ORDER[r.overall] for r in results), default=0)
    return 1 if worst >= SEVERITY_ORDER["HIGH"] else 0


if __name__ == "__main__":
    sys.exit(main())
