# Test results

Run on 10 December 2026 with Python 3.14 and OpenSSL 4.0.3 on macOS (Apple silicon), using:

```bash
python3 -m unittest discover -s tests -v
```

The integration tests start local `openssl s_server` instances, including hybrid PQ, classical with static RSA, ML-DSA and dual-certificate servers. They need no network access.

Static analysis with `bandit` found nothing apart from three low-severity notes about `subprocess` usage. Those calls take an argument list (no shell), and the input to them is validated.

```text
test_classic_rsa2048_needs_migration (test_pqc_tls_check.TestAssess.test_classic_rsa2048_needs_migration) ... ok
test_findings_sorted (test_pqc_tls_check.TestAssess.test_findings_sorted) ... ok
test_full_pq (test_pqc_tls_check.TestAssess.test_full_pq) ... ok
test_hybrid (test_pqc_tls_check.TestAssess.test_hybrid) ... ok
test_interception (test_pqc_tls_check.TestAssess.test_interception) ... ok
test_krsa_critical (test_pqc_tls_check.TestAssess.test_krsa_critical) ... ok
test_mosca_passes_short_lived_data (test_pqc_tls_check.TestAssess.test_mosca_passes_short_lived_data) ... ok
test_pq_not_preferred (test_pqc_tls_check.TestAssess.test_pq_not_preferred) ... ok
test_unreachable (test_pqc_tls_check.TestAssess.test_unreachable) ... ok
test_weak_rsa (test_pqc_tls_check.TestAssess.test_weak_rsa) ... ok
test_keys (test_pqc_tls_check.TestClassify.test_keys) ... ok
test_classic_server (test_pqc_tls_check.TestIntegration.test_classic_server) ... ok
test_cli_end_to_end_and_exit_code (test_pqc_tls_check.TestIntegration.test_cli_end_to_end_and_exit_code) ... ok
test_cli_rejects_bad_args (test_pqc_tls_check.TestIntegration.test_cli_rejects_bad_args) ... ok
test_closed_port (test_pqc_tls_check.TestIntegration.test_closed_port) ... ok
test_credentials_not_echoed (test_pqc_tls_check.TestIntegration.test_credentials_not_echoed) ... ok
test_dual_cert_finds_rsa (test_pqc_tls_check.TestIntegration.test_dual_cert_finds_rsa) ... ok
test_ec_only_no_rsa_cert (test_pqc_tls_check.TestIntegration.test_ec_only_no_rsa_cert) ... ok
test_hostile_subject_outputs (test_pqc_tls_check.TestIntegration.test_hostile_subject_outputs) ... ok
test_hybrid_server (test_pqc_tls_check.TestIntegration.test_hybrid_server) ... ok
test_interception_flagged (test_pqc_tls_check.TestIntegration.test_interception_flagged) ... ok
test_mldsa_server (test_pqc_tls_check.TestIntegration.test_mldsa_server) ... ok
test_not_tls (test_pqc_tls_check.TestIntegration.test_not_tls) ... ok
test_prefers_classic (test_pqc_tls_check.TestIntegration.test_prefers_classic) ... ok
test_stress_concurrent (test_pqc_tls_check.TestIntegration.test_stress_concurrent)
100 targets x 3 probes through 16 workers against local servers. ... 
  stress: 100 targets in 0.9s
ok
test_csv_formula (test_pqc_tls_check.TestOutputSafety.test_csv_formula) ... ok
test_error_summary (test_pqc_tls_check.TestOutputSafety.test_error_summary) ... ok
test_sanitize (test_pqc_tls_check.TestOutputSafety.test_sanitize) ... ok
test_classic_ec (test_pqc_tls_check.TestParseHandshake.test_classic_ec) ... ok
test_failed (test_pqc_tls_check.TestParseHandshake.test_failed) ... ok
test_garbage (test_pqc_tls_check.TestParseHandshake.test_garbage) ... ok
test_hybrid (test_pqc_tls_check.TestParseHandshake.test_hybrid) ... ok
test_tls12_ecdh_curve (test_pqc_tls_check.TestParseHandshake.test_tls12_ecdh_curve) ... ok
test_tls12_indented_verify (test_pqc_tls_check.TestParseHandshake.test_tls12_indented_verify) ... ok
test_invalid (test_pqc_tls_check.TestParseTarget.test_invalid) ... ok
test_valid (test_pqc_tls_check.TestParseTarget.test_valid) ... ok
test_large_output (test_pqc_tls_check.TestStressParsing.test_large_output) ... ok
test_pathological_regex (test_pqc_tls_check.TestStressParsing.test_pathological_regex) ... ok
test_target_file (test_pqc_tls_check.TestStressParsing.test_target_file) ... ok

----------------------------------------------------------------------
Ran 39 tests in 4.639s

OK
```
