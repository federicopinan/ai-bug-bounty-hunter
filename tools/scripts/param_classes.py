#!/usr/bin/env python3
"""Offline, deterministic, name-driven per-parameter attack classifier.

Classification uses the parameter name only. It never probes requests, makes
no network calls, and makes no authorization decision. See
THIRD_PARTY_CLAUDE_BUGHUNTER_LICENSE for attribution.
"""
import json
import sys

PARAM_NOISE = {
    "utm_source", "utm_medium", "utm_campaign", "utm_content", "utm_term",
    "gclid", "fbclid", "msclkid", "mc_cid", "mc_eid", "ref", "trk", "v",
    "ver", "_", "ts", "cache", "cb", "rnd", "version",
}

MAX_CLASSES = 3


def classes_for_param(name, url=""):
    """Ranked attack classes for one parameter name (max 3).

    `url` is accepted for signature parity with upstream and is intentionally
    unused: the result depends on the parameter name alone.
    """
    n = (name or "").lower()
    cls = []

    def add(*cs):
        for c in cs:
            if c not in cls:
                cls.append(c)

    if n in ("url", "uri", "next", "dest", "destination", "u", "link", "target", "return", "continue") \
            or any(k in n for k in ("redirect", "returnurl", "return_to", "callback", "goto", "forward")):
        add("open-redirect", "ssrf")
    if any(k in n for k in ("image", "fetch", "webhook", "proxy", "feed", "remote", "load_url")):
        add("ssrf")
    if (any(k in n for k in ("file", "path", "template", "include", "document", "folder", "dir"))
            and not n.endswith("id")):
        add("lfi")
    if n in ("id", "uid", "pid", "oid", "gid") or n.endswith(("_id", "id")) \
            or any(k in n for k in ("user", "account", "order", "invoice", "node", "post", "item", "doc", "page", "cat", "tag", "profile")):
        add("idor", "sqli")
    if n in ("q", "s", "query", "search", "keyword", "filter", "term", "sort", "name", "email", "cat", "tag", "lang"):
        add("sqli", "xss")
    if any(k in n for k in ("auth", "token", "session", "login", "sso", "saml", "oauth")):
        add("auth-bypass")
    if any(k in n for k in ("otp", "mfa", "2fa", "totp", "captcha", "recaptcha")):
        add("mfa", "brute-force", "captcha-bypass")
    if any(k in n for k in ("reset", "recover", "forgot")):
        add("forgot-password", "ato")
    if "jwt" in n:
        add("jwt-crypto", "auth-bypass")
    if any(k in n for k in ("websocket", "socket")):
        add("websocket")
    if not cls:
        add("sqli", "xss", "idor")
    return cls[:MAX_CLASSES]


def is_noise(name):
    """True when the parameter name is inert tracking/cache noise."""
    return (name or "").lower() in PARAM_NOISE


def main(argv):
    if "--names" in argv:
        print(json.dumps(sorted(PARAM_NOISE)))
        return 0
    if not argv:
        print("usage: param_classes.py <param-name> [<param-name> ...]\n"
              "       param_classes.py --names", file=sys.stderr)
        return 2
    for name in argv:
        print(json.dumps({"param": name, "classes": classes_for_param(name),
                          "noise": is_noise(name)}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
