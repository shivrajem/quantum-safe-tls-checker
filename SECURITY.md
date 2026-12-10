# Security policy

## Reporting a vulnerability

Please report security issues in this tool **privately**, not in a public issue.

Use GitHub's private reporting: open the repository's **Security** tab and choose **Report a vulnerability**.

Please include:

- what the issue is and where it is (file and line, or the command-line option)
- steps or a target configuration that reproduces it
- the impact you expect, for example command or option injection, or misleading output

You should get an acknowledgement within 7 days. This is a personal project maintained in spare time, so fixes are best effort. Once a fix is released, you will be credited unless you would rather not be.

## Scope

In scope: the code in this repository (`pqc_tls_check.py`), such as unsafe handling of hostnames, certificate fields or OpenSSL output, injection into generated CSV or Excel files, or results that are wrong in a way that could mislead someone.

Out of scope:

- the configuration of any website the tool scans. Report those to the site's owner, not here.
- vulnerabilities in OpenSSL or Python themselves. Report those upstream.

## Responsible use

The tool makes only ordinary TLS handshakes, the same as a browser. Use it on systems you own or are entitled to assess. Its results are a point-in-time view, not a security audit.
