#!/usr/bin/env python3
"""
mini web vulnerability scanner
Checks:
 - directory listing
 - reflected XSS (basic)
 - basic SQL injection (error-based / boolean)
Usage:
    python3 scanner.py https://example.com --depth 1

ETHICS: Run only on sites you own or have permission to test.
"""

import sys
import argparse
import requests
from urllib.parse import urljoin, urlparse, parse_qs, urlencode
from bs4 import BeautifulSoup
import time
import random
import re

# ------- Configuration -------
HEADERS = {
    "User-Agent": "MiniScanner/1.0 (+https://github.com/krish-2911)"
}
TIMEOUT = 8
SLEEP_MIN = 0.5
SLEEP_MAX = 1.2

XSS_PAYLOAD = "<script>alert('__XSS__')</script>"
SQLI_TESTS = [
    "' OR '1'='1",
    "\" OR \"1\"=\"1",
    "'; -- ",
    "' OR 1=1 -- ",
    "\"; -- ",
]

SQL_ERRORS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "mysql_fetch",
    "syntax error",
    "sqlite3.OperationalError",
    "org.hibernate",
    "sqlstate"
]

DIR_INDEX_PATTERNS = [
    re.compile(r'Index of /', re.I),
    re.compile(r'Directory listing for', re.I),
    re.compile(r'Parent Directory', re.I),
    re.compile(r'<title>Index of', re.I)
]


# ------- Helpers -------

def safe_get(url):
    try:
        r = requests.get(url, headers=HEADERS, timeout=TIMEOUT, allow_redirects=True)
        return r
    except Exception as e:
        print(f"[!] Request error for {url}: {e}")
        return None

def sleep_random():
    time.sleep(random.uniform(SLEEP_MIN, SLEEP_MAX))

# ------- Directory listing check -------

def check_directory_listing(url):
    """
    If URL is a directory (ends with /) or can be treated as such,
    fetch and look for Index-of patterns and repeated href listing
    """
    # ensure trailing slash for directory probing
    parsed = urlparse(url)
    if not parsed.scheme:
        url = "http://" + url
        parsed = urlparse(url)
    # try both URL and with trailing slash
    candidates = [url]
    if not url.endswith('/'):
        candidates.append(url + '/')

    for c in candidates:
        r = safe_get(c)
        if not r:
            continue
        body = r.text
        for pat in DIR_INDEX_PATTERNS:
            if pat.search(body):
                return True, f"Directory listing pattern found at {c} ({pat.pattern})"
        # heuristic: many hrefs to files in body
        hrefs = re.findall(r'href="([^"]+)"', body)
        file_like = [h for h in hrefs if re.search(r'\.\w{2,4}$', h)]
        if len(file_like) >= 3:
            return True, f"Likely directory listing at {c} (found {len(file_like)} file links)"
    return False, None

# ------- XSS checks -------

def find_forms(url):
    """Return list of forms with action and inputs"""
    r = safe_get(url)
    if not r:
        return []
    soup = BeautifulSoup(r.text, "lxml")
    forms = []
    for form in soup.find_all("form"):
        action = form.get("action") or ""
        method = (form.get("method") or "get").lower()
        inputs = []
        for i in form.find_all(["input","textarea","select"]):
            name = i.get("name")
            typ = i.get("type") or i.name
            value = i.get("value") or ""
            inputs.append({"name": name, "type": typ, "value": value})
        forms.append({"action": action, "method": method, "inputs": inputs})
    return forms

def test_reflected_xss(url):
    """
    1) Test query parameters (GET) by injecting payload and seeing if it is reflected
    2) Test simple forms by submitting payload into text inputs (GET/POST)
    Returns list of findings.
    """
    findings = []
    parsed = urlparse(url)
    # test GET params if present
    if parsed.query:
        qs = parse_qs(parsed.query, keep_blank_values=True)
        for param in qs:
            sleep_random()
            # create new query where this param contains payload
            qs2 = {k: (XSS_PAYLOAD if k == param else v[0]) for k,v in qs.items()}
            new_url = parsed._replace(query=urlencode(qs2, doseq=True)).geturl()
            r = safe_get(new_url)
            if not r:
                continue
            if XSS_PAYLOAD in r.text:
                findings.append(("reflected_xss", new_url, f"Parameter '{param}' reflected payload"))
    # test forms
    forms = find_forms(url)
    for form in forms:
        action = form['action']
        method = form['method']
        dest = urljoin(url, action)
        # prepare payload body
        payload = {}
        for inp in form['inputs']:
            name = inp.get('name')
            if not name:
                continue
            typ = inp.get('type','text')
            if typ in ('text','search','email','textarea') or typ == 'password':
                payload[name] = XSS_PAYLOAD
            else:
                payload[name] = inp.get('value') or '1'
        try:
            sleep_random()
            if method == 'post':
                r = requests.post(dest, data=payload, headers=HEADERS, timeout=TIMEOUT)
            else:
                r = requests.get(dest, params=payload, headers=HEADERS, timeout=TIMEOUT)
        except Exception as e:
            continue
        if XSS_PAYLOAD in r.text:
            findings.append(("reflected_xss_form", dest, f"Form at {dest} reflected payload (method={method})"))
    return findings

# ------- SQLi checks -------

def check_sqli_by_errors(url):
    findings = []
    parsed = urlparse(url)
    # test GET params
    if parsed.query:
        qs = parse_qs(parsed.query, keep_blank_values=True)
        for param in qs:
            for payload in SQLI_TESTS:
                sleep_random()
                qs2 = {k: (payload if k == param else v[0]) for k,v in qs.items()}
                new_url = parsed._replace(query=urlencode(qs2, doseq=True)).geturl()
                r = safe_get(new_url)
                if not r:
                    continue
                text = r.text.lower()
                for err in SQL_ERRORS:
                    if err in text:
                        findings.append(("sqli_error", new_url, f"SQL error indicator '{err}' found when injecting {payload} into {param}"))
                        break
                # boolean-based check: look for differences in pages between true and false payloads
                # (quick heuristic)
            # boolean check
            sleep_random()
            true_qs = {k: ("1" if k==param else v[0]) for k,v in qs.items()}
            false_qs = {k: ("1' or '1'='2" if k==param else v[0]) for k,v in qs.items()}
            r1 = safe_get(parsed._replace(query=urlencode(true_qs, doseq=True)).geturl())
            r2 = safe_get(parsed._replace(query=urlencode(false_qs, doseq=True)).geturl())
            if r1 and r2 and len(r1.text) != len(r2.text):
                findings.append(("sqli_boolean", url, f"Page length differs for boolean payloads on parameter {param}"))
    # forms: simple POST injection tests
    forms = find_forms(url)
    for form in forms:
        dest = urljoin(url, form['action'])
        method = form['method']
        text_inputs = [i for i in form['inputs'] if i.get('name')]
        for t in text_inputs:
            name = t['name']
            for payload in SQLI_TESTS:
                sleep_random()
                data = {}
                for inp in text_inputs:
                    if inp['name'] == name:
                        data[inp['name']] = payload
                    else:
                        data[inp['name']] = inp.get('value') or '1'
                try:
                    if method == 'post':
                        r = requests.post(dest, data=data, headers=HEADERS, timeout=TIMEOUT)
                    else:
                        r = requests.get(dest, params=data, headers=HEADERS, timeout=TIMEOUT)
                except Exception:
                    continue
                if not r:
                    continue
                text = r.text.lower()
                for err in SQL_ERRORS:
                    if err in text:
                        findings.append(("sqli_error_form", dest, f"SQL error indicator '{err}' in form response when injecting into {name}"))
                        break
    return findings

# ------- Runner / CLI -------

def scan_target(url, depth=0):
    results = {"target": url, "directory_listing": None, "xss": [], "sqli": []}
    print(f"[+] Scanning {url}")
    # directory listing
    dl_found, dl_msg = check_directory_listing(url)
    results["directory_listing"] = {"found": dl_found, "detail": dl_msg}
    if dl_found:
        print(f"  [!] Directory listing: {dl_msg}")

    # XSS
    xss = test_reflected_xss(url)
    results["xss"] = xss
    for f in xss:
        print(f"  [!] XSS: {f[1]} -- {f[2]}")

    # SQLi
    sqli = check_sqli_by_errors(url)
    results["sqli"] = sqli
    for s in sqli:
        print(f"  [!] SQLi: {s[1]} -- {s[2]}")

    # optionally follow links (depth>0) to scan other pages on same host
    if depth > 0:
        try:
            r = safe_get(url)
            if r:
                soup = BeautifulSoup(r.text, "lxml")
                anchors = []
                domain = urlparse(url).netloc
                for a in soup.find_all("a", href=True):
                    href = urljoin(url, a['href'])
                    parsed = urlparse(href)
                    if parsed.netloc == domain:
                        anchors.append(href)
                # dedupe
                unique = list(dict.fromkeys(anchors))
                to_scan = unique[: min(10, len(unique))]  # limit breadth
                for u in to_scan:
                    sleep_random()
                    subres = scan_target(u, depth=depth-1)
                    # aggregate
                    results.setdefault('subpages', []).append(subres)
        except Exception as e:
            pass

    return results

def parse_args():
    p = argparse.ArgumentParser(description="Mini Web Vulnerability Scanner (XSS/SQLi/Directory Listing)")
    p.add_argument("target", help="Target URL (include http/https). Example: https://example.com/page.php?id=2")
    p.add_argument("--depth", type=int, default=0, help="Depth to crawl internal links (default 0)")
    return p.parse_args()

def main():
    args = parse_args()
    res = scan_target(args.target, depth=args.depth)
    # for demo purposes print summary
    print("\n--- Summary ---")
    print(f"Target: {res['target']}")
    print("Directory listing:", res['directory_listing'])
    print("XSS findings:", len(res['xss']))
    print("SQLi findings:", len(res['sqli']))
    if 'subpages' in res:
        print("Scanned subpages:", len(res['subpages']))

if __name__ == "__main__":
    main()
