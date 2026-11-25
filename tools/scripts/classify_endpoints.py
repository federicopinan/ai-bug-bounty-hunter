#!/usr/bin/env python3
"""Offline advisory classification; see THIRD_PARTY_CLAUDE_BUGHUNTER_LICENSE."""
import json
import re
import sys
from urllib.parse import urlsplit


def classify(item):
    """Cheap heuristic -> likely vuln class (no LLM). Param-name signals win first."""
    url = item.get("url", "").lower()
    p = (item.get("param", "") or "").lower()
    PARAM = {
        "open-redirect": {"url", "uri", "next", "redirect", "return", "returnurl", "return_url",
                          "callback", "goto", "dest", "destination", "continue", "u", "link", "target"},
        "lfi": {"file", "path", "page", "template", "include", "doc", "document", "filename", "filepath", "load"},
        "ssrf": {"image", "imageurl", "image_url", "fetch", "webhook", "proxy", "feed", "host", "port", "ip", "endpoint"},
        "idor": {"id", "uid", "user", "userid", "user_id", "account", "accountid", "order",
                 "orderid", "invoice", "docid", "pid", "oid", "ref"},
        "sqli": {"q", "query", "search", "keyword", "s", "term", "filter", "sort"},
    }
    for cls, names in PARAM.items():
        if p in names:
            return cls
    rules = [
        (("ws://", "wss://", "/socket.io", "websocket"), "websocket"),
        (("/graphql",), "graphql"),
        (("/chat", "/ai", "/llm", "completion", "/assistant", "/agent", "prompt", "/copilot"), "llm-ai"),
        (("redirect", "returnurl", "callback", "goto", "/go"), "open-redirect"),
        (("/upload", "filename", "filepath", "/download", "/file"), "lfi"),
        (("/account", "/users", "/user/", "userid", "/profile", "/order", "/invoice", "/report", "/export"), "idor"),
        (("/search", "/query", "keyword"), "sqli"),
        (("/login", "/signin", "/register", "/auth", "/oauth", "/token", "/session"), "auth-bypass"),
        (("/proxy", "/fetch", "webhook"), "ssrf"),
        (("/jenkins", "/teamcity", "/drone", "/argo", "/.gitlab-ci", "/.github/workflows"), "cicd"),
        (("kubernetes", "/apis/", "/api/v1/namespaces", "kubelet"), "k8s"),
        (("s3.amazonaws", "storage.googleapis", "blob.core.windows", "cloudfront.net"), "cloud-misconfig"),
        (("/forgot-password", "/forgot", "/reset-password", "/password-reset", "/recover"), "forgot-password"),
        (("captcha", "recaptcha"), "captcha-bypass"),
        (("jwt",), "jwt-crypto"),
    ]
    for keys, cls in rules:
        if any(k in url for k in keys):
            return cls
    return "idor" if p else "info-leak"


def classify_all(item, max_classes=3):
    """Rank plausible classes using the upstream ordered, deduplicated rules."""
    if item.get("source") == "secret" and item.get("vuln_class"):
        return [item["vuln_class"]]
    classes = [classify(item)]
    url = item.get("url", "").lower()
    p = (item.get("param", "") or "").lower()
    extras = []
    if any(k in url for k in ("/chat", "/ai", "/llm", "/assistant", "/agent", "/copilot")):
        extras += ["llm-ai", "ssrf", "info-leak"]
    if any(k in url for k in ("/search", "/query")) or p in ("q", "query", "search", "s", "keyword", "filter"):
        extras += ["xss", "sqli", "ssti"]
    if "redirect" in url or p in ("url", "uri", "next", "redirect", "return", "callback", "dest", "u"):
        extras += ["open-redirect", "ssrf"]
    if "/graphql" in url:
        extras += ["graphql", "info-leak"]
    if any(k in url for k in ("/api", "/rest", "/v1", "/v2")):
        extras += ["info-leak", "idor", "auth-bypass"]
    if any(k in url for k in ("ws://", "wss://", "/socket.io", "websocket")):
        extras += ["websocket"]
    if re.search(r"/v\d+/", url):
        extras += ["shadow-api"]
    if p:
        extras += ["idor", "sqli", "xss"]
    for e in extras:
        if e not in classes:
            classes.append(e)
    return classes[:max_classes]


def main():
    rows = []
    for number, line in enumerate(sys.stdin, 1):
        fields = line.split()
        if len(fields) != 2 or not re.fullmatch(r"[1-5][0-9]{2}", fields[0]):
            raise ValueError(f"invalid STATUS URL row at line {number}")
        status, url = fields
        try:
            parsed = urlsplit(url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.port == 0:
                raise ValueError
        except ValueError:
            raise ValueError(f"invalid URL at line {number}") from None
        rows.append({"status": int(status), "url": url, "classes": classify_all({"url": url})})
    for row in rows:
        print(json.dumps(row))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, UnicodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
