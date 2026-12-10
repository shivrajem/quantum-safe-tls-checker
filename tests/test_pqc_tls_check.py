# Copyright (c) 2026 Shivraj Mudaliyar. SPDX-License-Identifier: Apache-2.0. Provided "as is", without warranty (see LICENSE).
"""Unit, integration, stress and security tests for pqc_tls_check.

Run:  python3 -m unittest discover -s tests -v
Integration tests start local `openssl s_server` instances (needs OpenSSL 3.5+).
"""
import csv
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout, redirect_stderr

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import pqc_tls_check as m  # noqa: E402

OPENSSL, MLKEM = m.find_openssl(None)

HYBRID_OUT = """CONNECTED(00000006)
---
Certificate chain
 0 s:CN=example.com
   i:C=US, O=Let's Encrypt, CN=R11
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Nov 16 17:06:07 2026 GMT; NotAfter: Feb 14 18:06:04 2027 GMT
 1 s:C=US, O=Let's Encrypt, CN=R11
   i:C=US, O=Internet Security Research Group, CN=ISRG Root X1
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Mar 13 00:00:00 2024 GMT; NotAfter: Mar 12 23:59:59 2027 GMT
---
Server certificate
Negotiated TLS1.3 group: X25519MLKEM768
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Verify return code: 0 (ok)
"""

CLASSIC_OUT = """Certificate chain
 0 s:CN=www.example.org
   i:CN=Some Forward-Trust-ECDSA CA
   a:PKEY: EC, (prime256v1); sigalg: ecdsa-with-SHA256
   v:NotBefore: Nov 16 17:06:07 2026 GMT; NotAfter: Feb 14 18:06:04 2027 GMT
---
Peer Temp Key: X25519, 253 bits
---
New, TLSv1.2, Cipher is ECDHE-ECDSA-AES128-GCM-SHA256
Verify return code: 10 (certificate has expired)
"""

FAILED_OUT = """error:0A000410:SSL routines:ssl3_read_bytes:tls alert handshake failure
Negotiated TLS1.3 group NID: 0
New, (NONE), Cipher is (NONE)
"""


def mk_result(**kw):
    r = m.Result(target="h:443", host="h", port=443, reachable=True,
                 protocol="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384",
                 kex_group="X25519", verify="ok", pq_supported=False,
                 rsa_kex_supported=False,
                 chain=[m.CertInfo(0, "CN=h", "CN=CA", "RSA", 2048, "sha256WithRSAEncryption")])
    for k, v in kw.items():
        setattr(r, k, v)
    return r


def titles(r):
    return {f.title for f in r.findings}


# ---------------------------------------------------------------- unit
class TestParseTarget(unittest.TestCase):
    def test_valid(self):
        cases = {"example.com": ("example.com", 443),
                 "Example.COM:8443": ("example.com", 8443),
                 "https://example.com/path?q=1": ("example.com", 443),
                 "https://example.com:9443/": ("example.com", 9443),
                 "10.1.2.3:4443": ("10.1.2.3", 4443),
                 "[2001:db8::1]:443": ("2001:db8::1", 443),
                 "2001:db8::1": ("2001:db8::1", 443),
                 "a_b.example.com": ("a_b.example.com", 443),
                 "example.com.": ("example.com", 443)}
        for raw, want in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(m.parse_target(raw), want)

    def test_invalid(self):
        for raw in ["", " ", "-connect", "-proxy=evil:1", "exa mple.com", "host:0",
                    "host:70000", "host:abc", "ftp://x.com", "https://u:p@x.com",
                    "a;rm -rf /", "$(id).com", "`id`", "x.com\nevil", "a" * 400,
                    "[::1", "-.com", "host:-1", "file:///etc/passwd", "x.com:443:1"]:
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    m.parse_target(raw)


class TestParseHandshake(unittest.TestCase):
    def test_hybrid(self):
        d = m.parse_handshake(HYBRID_OUT)
        self.assertEqual(d["protocol"], "TLSv1.3")
        self.assertEqual(d["group"], "X25519MLKEM768")
        self.assertEqual(d["verify"], "ok")
        self.assertEqual(len(d["chain"]), 2)
        leaf = d["chain"][0]
        self.assertEqual((leaf.key_type, leaf.key_bits), ("RSA", 2048))
        self.assertEqual(leaf.sig_alg, "sha256WithRSAEncryption")
        self.assertIn("2027", leaf.not_after)
        self.assertIn("R11", leaf.issuer)

    def test_classic_ec(self):
        d = m.parse_handshake(CLASSIC_OUT)
        self.assertEqual(d["group"], "X25519")
        self.assertEqual(d["chain"][0].key_bits, 256)
        self.assertTrue(d["chain"][0].key_type.startswith("EC"))
        self.assertTrue(d["verify"].startswith("10"))

    def test_tls12_ecdh_curve(self):
        d = m.parse_handshake("Peer Temp Key: ECDH, prime256v1, 256 bits\n")
        self.assertEqual(d["group"], "ECDH prime256v1")

    def test_tls12_indented_verify(self):
        # TLS 1.2 output prints the verify result indented inside the SSL-Session block
        out = ("New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384\nSSL-Session:\n"
               "    Protocol  : TLSv1.2\n    Verify return code: 10 (certificate has expired)\n")
        self.assertEqual(m.parse_handshake(out)["verify"], "10 (certificate has expired)")

    def test_failed(self):
        self.assertFalse(m.handshake_ok(FAILED_OUT))
        d = m.parse_handshake(FAILED_OUT)
        self.assertEqual((d["cipher"], d["group"]), ("", ""))

    def test_garbage(self):
        for blob in ["", "\x00\xff" * 100, "New, TLS, Cipher is", " 0 s:\n a:PKEY: ;"]:
            m.parse_handshake(blob)  # must not raise


class TestClassify(unittest.TestCase):
    def test_keys(self):
        self.assertEqual(m.classify_key("RSA", 1024)[0], "CRITICAL")
        self.assertEqual(m.classify_key("RSA", 2048)[0], "LOW")
        self.assertIn("NOT breakable", m.classify_key("RSA", 2048)[1])
        self.assertEqual(m.classify_key("RSA", 4096)[0], "INFO")
        self.assertEqual(m.classify_key("EC (prime256v1)", 256)[0], "INFO")
        self.assertEqual(m.classify_key("ML-DSA-65", 15616)[0], "INFO")
        self.assertEqual(m.classify_key("DSA", 1024)[0], "HIGH")
        self.assertEqual(m.classify_key("", 0)[0], "MEDIUM")


class TestAssess(unittest.TestCase):
    def a(self, r, **kw):
        args = dict(data_years=10, migration_years=5, crqc_year=2035, now_year=2026)
        args.update(kw)
        return m.assess(r, **args)

    def test_classic_rsa2048_needs_migration(self):
        r = self.a(mk_result())
        self.assertIn("No post-quantum key exchange", titles(r))
        self.assertIn("Mosca's inequality fails", titles(r))
        self.assertTrue(r.migrate_verdict.startswith("YES - migrate now"))
        self.assertEqual(r.overall, "HIGH")

    def test_mosca_passes_short_lived_data(self):
        r = self.a(mk_result(), data_years=1, migration_years=2)
        self.assertNotIn("Mosca's inequality fails", titles(r))
        self.assertTrue(r.migrate_verdict.startswith("YES - plan it"))

    def test_hybrid(self):
        r = self.a(mk_result(kex_group="X25519MLKEM768", pq_supported=True))
        self.assertTrue(r.kex_is_pq)
        self.assertNotIn("No post-quantum key exchange", titles(r))
        self.assertIn("Plan certificate migration", r.migrate_verdict)
        self.assertEqual(r.overall, "MEDIUM")

    def test_pq_not_preferred(self):
        r = self.a(mk_result(pq_supported=True, pq_group_accepted="X25519MLKEM768"))
        self.assertIn("PQ key exchange supported but not preferred", titles(r))

    def test_krsa_critical(self):
        r = self.a(mk_result(rsa_kex_supported=True))
        self.assertEqual(r.overall, "CRITICAL")

    def test_weak_rsa(self):
        r = self.a(mk_result(chain=[m.CertInfo(0, key_type="RSA", key_bits=1024)]))
        self.assertEqual(r.overall, "CRITICAL")

    def test_full_pq(self):
        r = self.a(mk_result(kex_group="X25519MLKEM768", verify="ok",
                             chain=[m.CertInfo(0, key_type="ML-DSA-65", key_bits=15616)]))
        self.assertEqual(r.overall, "INFO")
        self.assertIn("PQ-ready", r.migrate_verdict)

    def test_interception(self):
        r = self.a(mk_result(interception_suspected=True))
        self.assertIn("TLS interception proxy detected", titles(r))

    def test_unreachable(self):
        r = self.a(m.Result(target="x:1", host="x", port=1, error="connection refused"))
        self.assertEqual(r.overall, "INFO")

    def test_findings_sorted(self):
        r = self.a(mk_result(rsa_kex_supported=True))
        sev = [m.SEVERITY_ORDER[f.severity] for f in r.findings]
        self.assertEqual(sev, sorted(sev, reverse=True))


class TestOutputSafety(unittest.TestCase):
    def test_sanitize(self):
        self.assertNotIn("\x1b", m.sanitize("CN=\x1b[31mred\x1b[0m"))
        self.assertNotIn("\u202e", m.sanitize("abc\u202edef"))
        self.assertEqual(len(m.sanitize("x" * 1000, 50)), 50)

    def test_csv_formula(self):
        for bad in ["=cmd|' /C calc'!A0", "+1", "-2+3", "@SUM(A1)"]:
            self.assertTrue(m.csv_safe(bad).startswith("'"))
        self.assertEqual(m.csv_safe("CN=ok"), "CN=ok")

    def test_error_summary(self):
        self.assertEqual(m.summarize_error("BIO_connect:Connection refused:x", 1),
                         "connection refused")
        self.assertIn("handshake failure", m.summarize_error(FAILED_OUT, 1))


# ---------------------------------------------------------------- integration
def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(MLKEM, "OpenSSL with ML-KEM required")
class TestIntegration(unittest.TestCase):
    """Real handshakes against local s_server instances."""
    procs = []

    @classmethod
    def gen(cls, name, newkey, subj="/CN=localhost"):
        key, crt = os.path.join(cls.tmp, name + ".key"), os.path.join(cls.tmp, name + ".crt")
        subprocess.run([OPENSSL, "req", "-x509", "-newkey", newkey,
                        *(["-pkeyopt", "ec_paramgen_curve:P-256"] if newkey == "ec" else []), "-nodes", "-keyout", key,
                        "-out", crt, "-subj", subj, "-days", "2"], check=True,
                       capture_output=True)
        return crt, key

    @classmethod
    def serve(cls, crt, key, *extra):
        port = free_port()
        p = subprocess.Popen([OPENSSL, "s_server", "-accept", str(port), "-cert", crt,
                              "-key", key, "-quiet", "-www", *extra],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             stdin=subprocess.DEVNULL)
        cls.procs.append(p)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        return f"127.0.0.1:{port}"

    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory()
        cls.tmp = cls.td.name
        rsa = cls.gen("rsa", "rsa:2048")
        ml = cls.gen("ml", "mldsa65")
        # Hostile subject: formula, ANSI escape attempt, bidi override.
        evil = cls.gen("evil", "rsa:2048", "/CN==HYPERLINK(\"http://x\")/O=\x1b[31mRED")
        cls.hybrid = cls.serve(*rsa, "-cipher", "ECDHE+AESGCM")
        cls.classic = cls.serve(*rsa, "-groups", "x25519:secp256r1", "-tls1_2")
        cls.mldsa = cls.serve(*ml)
        cls.evil = cls.serve(*evil)
        ec = cls.gen("ec", "ec", "/CN=localhost")
        cls.ec_only = cls.serve(*ec)
        cls.dual = cls.serve(*ec, "-dcert", rsa[0], "-dkey", rsa[1])
        proxy = cls.gen("proxy", "rsa:3072", "/CN=Corp SSL Inspection CA")
        cls.proxied = cls.serve(*proxy)
        cls.prefer_classic = cls.serve(*rsa, "-groups", "x25519:X25519MLKEM768",
                                       "-serverpref")

    @classmethod
    def tearDownClass(cls):
        for p in cls.procs:
            p.kill()
            p.wait()
        cls.td.cleanup()

    def run_one(self, target):
        r = m.scan(target, OPENSSL, MLKEM, 10)
        return m.assess(r, 10, 5, 2035, now_year=2026)

    def test_hybrid_server(self):
        r = self.run_one(self.hybrid)
        self.assertTrue(r.reachable, r.error)
        self.assertEqual(r.kex_group, "X25519MLKEM768")
        self.assertFalse(r.rsa_kex_supported)
        self.assertEqual(r.chain[0].key_bits, 2048)

    def test_classic_server(self):
        r = self.run_one(self.classic)
        self.assertFalse(r.kex_is_pq)
        self.assertFalse(r.pq_supported)
        self.assertTrue(r.rsa_kex_supported)
        self.assertEqual(r.overall, "CRITICAL")

    def test_prefers_classic(self):
        r = self.run_one(self.prefer_classic)
        self.assertEqual(r.kex_group, "X25519")
        self.assertTrue(r.pq_supported)
        self.assertIn("PQ key exchange supported but not preferred", titles(r))

    def test_mldsa_server(self):
        r = self.run_one(self.mldsa)
        self.assertTrue(r.chain[0].key_type.startswith("ML-DSA"))
        self.assertIn("PQ-ready", r.migrate_verdict)

    def test_dual_cert_finds_rsa(self):
        r = self.run_one(self.dual)
        self.assertTrue(r.chain[0].key_type.startswith("EC"))
        self.assertIsNotNone(r.rsa_cert)
        self.assertEqual((r.rsa_cert.key_type, r.rsa_cert.key_bits), ("RSA", 2048))
        self.assertIn("Also serves an RSA certificate", r.classical_verdict)

    def test_ec_only_no_rsa_cert(self):
        r = self.run_one(self.ec_only)
        self.assertTrue(r.reachable, r.error)
        self.assertIsNone(r.rsa_cert)
        self.assertFalse(r.rsa_kex_supported)

    def test_interception_flagged(self):
        r = self.run_one(self.proxied)
        self.assertTrue(r.interception_suspected)
        self.assertIn("TLS interception proxy detected", titles(r))

    def test_closed_port(self):
        r = self.run_one(f"127.0.0.1:{free_port()}")
        self.assertFalse(r.reachable)
        self.assertEqual(r.error, "connection refused")

    def test_not_tls(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            r = m.scan(f"127.0.0.1:{port}", OPENSSL, MLKEM, 2)
        finally:
            srv.close()
        self.assertFalse(r.reachable)

    def test_hostile_subject_outputs(self):
        with tempfile.TemporaryDirectory() as td:
            cp, jp = os.path.join(td, "o.csv"), os.path.join(td, "o.json")
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                m.main([self.evil, "--csv", cp, "--json", jp, "--timeout", "10"])
            self.assertNotIn("\x1b[31m", out.getvalue())
            with open(cp, newline="") as fh:
                for row in csv.reader(fh):
                    for cell in row:
                        self.assertFalse(cell[:1] in "=+-@" and cell, cell)
            with open(jp) as fh:
                json.load(fh)

    def test_cli_end_to_end_and_exit_code(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = m.main([self.classic, self.mldsa, "-q", "--no-color"])
        self.assertEqual(rc, 1)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(m.main([self.mldsa, "-q"]), 0)

    def test_cli_rejects_bad_args(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(m.main(["x.com", "--workers", "999"]), 2)
            self.assertEqual(m.main(["x.com", "--timeout", "0"]), 2)
            self.assertEqual(m.main([]), 2)
            self.assertEqual(m.main(["a.com", "b.com", "--max-targets", "1"]), 2)

    def test_credentials_not_echoed(self):
        r = m.scan("https://admin:S3cret@x.com", OPENSSL, MLKEM, 2)
        self.assertNotIn("S3cret", r.target + r.error)

    # ------------------------------------------------------------ stress
    def test_stress_concurrent(self):
        """100 targets x 3 probes through 16 workers against local servers."""
        targets = [self.hybrid, self.classic, self.mldsa, self.prefer_classic, self.dual] * 20
        t0 = time.time()
        with redirect_stdout(io.StringIO()):
            rc = m.main(targets + ["-q", "--workers", "16", "--timeout", "10"])
        # main dedupes, so also drive scan() directly for the full load
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(16) as ex:
            res = list(ex.map(lambda t: m.scan(t, OPENSSL, MLKEM, 10), targets))
        dt = time.time() - t0
        ok = sum(r.reachable for r in res)
        self.assertEqual(ok, len(targets), [r.error for r in res if not r.reachable][:3])
        self.assertEqual(rc, 1)
        print(f"\n  stress: {len(targets)} targets in {dt:.1f}s", file=sys.stderr)


class TestStressParsing(unittest.TestCase):
    def test_large_output(self):
        blob = HYBRID_OUT + ("   i:" + "A" * 1000 + "\n") * 2000
        t0 = time.time()
        m.parse_handshake(blob[: m.MAX_OUTPUT])
        self.assertLess(time.time() - t0, 2)

    def test_pathological_regex(self):
        # ReDoS-style inputs against hostname / chain regexes
        t0 = time.time()
        for s in ["a" * 63 + "." * 200 + "!", ("a-" * 120) + "!", "-" * 300]:
            try:
                m.parse_target(s)
            except ValueError:
                pass
        m.parse_handshake("   a:PKEY: " + "x," * 50000)
        self.assertLess(time.time() - t0, 2)

    def test_target_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("# comment\nexample.com\n\nexample.com  # dup\nb.example:8443\n")
        try:
            ns = m.build_parser().parse_args(["-f", fh.name])
            self.assertEqual(m.load_targets(ns), ["example.com", "b.example:8443"])
        finally:
            os.unlink(fh.name)


if __name__ == "__main__":
    unittest.main()
