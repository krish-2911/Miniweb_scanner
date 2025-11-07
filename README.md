# Mini Web Vulnerability Scanner

A lightweight, educational **Web Vulnerability Scanner** that performs a few non-destructive checks against a target web page:

* **Reflected XSS** (basic, reflected payloads)
* **Basic SQL injection** (error-based + simple boolean heuristic)
* **Directory listing detection**

This tool is intended for **learning, demos, and testing on systems you own or are explicitly authorized to test** (DVWA, Juice Shop, local test pages). It is **not** an exploitation framework.

---

## Features

* Probes URL query parameters and forms for reflected XSS.
* Injects common SQL payloads and scans responses for database error messages or boolean differences.
* Detects directory index/listing pages by looking for "Index of /", `Parent Directory`, and many file-like links.
* Optional shallow crawl (follow internal links up to a configured depth).
* Prints a readable summary and simple evidence for any findings.

---

## Ethics & Safety (READ THIS FIRST)

**Do not run this scanner against websites you do not own or do not have explicit written permission to test.**
Unauthorized scanning may be illegal and can be interpreted as malicious activity. Use only on:

* Local development servers
* Intentionally vulnerable labs (DVWA, OWASP Juice Shop)
* Hosts for which you have explicit permission

Always respect robots.txt, rate limits, and institutional rules.

---

## Requirements

Tested with Python 3.8+. Create and activate a virtual environment, then install:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

`requirements.txt`:

```
requests
beautifulsoup4
lxml
```

---

## Files

* `scanner.py` — main scanner script (XSS / SQLi / directory listing)
* `requirements.txt` — Python deps
* `README.md` — this file

---

## Quickstart / Usage

Basic scan of a single page (no crawl):

```bash
python3 scanner.py "http://localhost/dvwa/vulnerabilities/xss_r/"
```

Scan and follow some internal links (depth 1):

```bash
python3 scanner.py "http://localhost:8000/" --depth 1
```

Show help:

```bash
python3 scanner.py -h
```

---

## Examples & Expected Output

Running:

```bash
python3 scanner.py "http://localhost/dvwa/vulnerabilities/xss_r/"
```

You might see output like:

```
[+] Scanning http://localhost/dvwa/vulnerabilities/xss_r/
  [!] XSS: http://localhost/dvwa/vulnerabilities/xss_r/?name=<script>alert('__XSS__')</script> -- Parameter 'name' reflected payload

--- Summary ---
Target: http://localhost/dvwa/vulnerabilities/xss_r/
Directory listing: {'found': False, 'detail': None}
XSS findings: 1
SQLi findings: 0
```

If directory listing is present:

```
[!] Directory listing: Likely directory listing at http://example.com/files/ (found 12 file links)
```

If SQL error-based injection is found:

```
[!] SQLi: http://example.com/item.php?id=1' -- SQL error indicator 'you have an error in your sql syntax' found
```

---

## How it works (brief)

* **Reflected XSS:** injects a harmless script payload into GET parameters and text form inputs. If the payload appears verbatim in the response HTML, the page is likely vulnerable to reflected XSS.
* **SQLi:** injects common SQL payloads and looks for error strings (MySQL, MSSQL, SQLite, generic SQL errors). Also performs a naive boolean-length difference test for simple boolean-based SQLi.
* **Directory listing:** requests the path (with and without trailing slash), inspects the HTML for index patterns and file-like `href`s.

These checks are **heuristics** — they are useful for triage but can produce false positives/false negatives. Use manual verification for any real assessment.

---

## Safe Targets for Testing

* **DVWA (Damn Vulnerable Web App)** — intentionally vulnerable.
* **OWASP Juice Shop** — modern vulnerable web app.
* **Local test pages** — create small forms/pages that echo query parameters for XSS testing.
* **Static file directories** you control (for directory listing experiments).

---

## Remediation / Recommendations (what to do if issues are found)

* **Reflected XSS:** sanitize and encode user-supplied output, use `Content-Security-Policy` (CSP), validate inputs server-side.
* **SQL Injection:** use parameterized queries / prepared statements (no string interpolation), least privilege DB users, input validation.
* **Directory Listing:** disable directory indexing on the web server (`Options -Indexes` for Apache, `autoindex off` for Nginx), ensure directories have `index.html` or appropriate access controls.

---

## Limitations & Next Steps (ideas for improvements)

* Add more payloads (DOM XSS, encoded payloads, obfuscated injections).
* Implement time-based blind SQLi detection (careful: impacts target response time).
* Add authenticated scanning support (login flow / session handling).
* Produce JSON/HTML reports and store evidence snippets.
* Respect `robots.txt`, implement rate limiting and politeness options.
* Add concurrency (async/threads) with throttling and retry logic.

---

## Reporting Template (for assignment/demo)

When you submit findings, include:

1. Target URL and timestamp of scan.
2. Exact payload(s) used.
3. Evidence snippet (response excerpt showing reflection or SQL error).
4. Severity and suggested remediation steps.
5. Confirmation that tests were run in an authorized environment (VM, DVWA, or with permission).

---

## License & Attribution

This project is for educational purposes. Use responsibly. You may reuse and adapt the code for learning, but do **not** use it for unauthorized scanning.

---

## Author

Krish Bhandari — cybersecurity student / developer
GitHub: `https://github.com/krish-2911`

---
