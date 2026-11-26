#!/usr/bin/env python3
"""Offline advisory mappings adapted from Claude-BugHunter (MIT)."""
import argparse
import json
from pathlib import Path

CLASS_SKILL = {
    'sqli': ['hunt-sqli'], 'nosqli': ['hunt-nosqli'], 'xss': ['hunt-xss', 'hunt-dom'],
    'ssrf': ['hunt-ssrf'], 'idor': ['hunt-idor'], 'open-redirect': ['hunt-open-redirect'],
    'lfi': ['hunt-lfi'], 'ssti': ['hunt-ssti'], 'rce': ['hunt-rce'], 'xxe': ['hunt-xxe'],
    'auth-bypass': ['hunt-auth-bypass', 'hunt-session'], 'ato': ['hunt-ato', 'hunt-forgot-password'],
    'llm-ai': ['hunt-llm-ai'], 'rag-vector': ['hunt-rag-vector', 'hunt-llm-ai'],
    'saml': ['hunt-saml'], 'oauth': ['hunt-oauth'], 'mfa': ['hunt-mfa-bypass'],
    'graphql': ['hunt-graphql'], 'fintech-graphql': ['hunt-fintech-graphql', 'hunt-graphql'],
    'csrf': ['hunt-csrf'], 'cors': ['hunt-cors'], 'clickjacking': ['hunt-clickjacking'],
    'info-leak': ['hunt-source-leak', 'hunt-api-misconfig'], 'secret': ['hunt-source-leak'],
    'shadow-api': ['hunt-shadow-api', 'hunt-source-leak'], 'spa-api': ['hunt-spa-api', 'hunt-source-leak'],
    'deserialization': ['hunt-deserialization'], 'file-upload': ['hunt-file-upload'],
    'host-header': ['hunt-host-header'], 'http-smuggling': ['hunt-http-smuggling'],
    'cache-poison': ['hunt-cache-poison'], 'race-condition': ['hunt-race-condition'],
    'business-logic': ['hunt-business-logic'], 'brute-force': ['hunt-brute-force'],
    'captcha-bypass': ['hunt-captcha-bypass'], 'forgot-password': ['hunt-forgot-password', 'hunt-ato'],
    'jwt-crypto': ['hunt-jwt-crypto', 'hunt-ato'], 'websocket': ['hunt-websocket'],
    'html-injection': ['hunt-html-injection', 'hunt-xss'],
    'exceptional-conditions': ['hunt-exceptional-conditions', 'hunt-source-leak'],
    'cicd': ['hunt-cicd'], 'k8s': ['hunt-k8s'], 'cloud-misconfig': ['hunt-cloud-misconfig'],
    'ldap': ['hunt-ldap'], 'ntlm-info': ['hunt-ntlm-info'], 'tls-network': ['hunt-tls-network'],
    'subdomain-takeover': ['hunt-subdomain'],
}
TECH_SKILL = {
    'next.js': ['hunt-nextjs'], 'node.js': ['hunt-nodejs'], 'react': ['hunt-dom'],
    'wordpress': ['hunt-sqli', 'hunt-idor'], 'laravel': ['hunt-laravel'], 'spring': ['hunt-springboot'],
    'asp.net': ['hunt-aspnet'], 'sharepoint': ['hunt-sharepoint'], 'graphql': ['hunt-graphql'],
    'grpc': ['hunt-grpc'], 'kubernetes': ['hunt-k8s'], 'docker': ['hunt-k8s'],
    'websocket': ['hunt-websocket'], 'socket.io': ['hunt-websocket'],
    'jenkins': ['hunt-cicd'], 'teamcity': ['hunt-cicd'], 'drone': ['hunt-cicd'],
    'argo': ['hunt-cicd'], 'github actions': ['hunt-cicd'], 'gitlab ci': ['hunt-cicd'],
}
WORKSPACE = Path(__file__).resolve().parents[2]


def nonempty(value):
    value = value.strip()
    if not value:
        raise argparse.ArgumentTypeError('value must not be empty')
    return value.lower()


def mapping(value, table):
    names = table.get(value, [])
    available = []
    for name in names:
        path = WORKSPACE / '.claude' / 'skills' / name / 'SKILL.md'
        try:
            resolved = path.resolve(strict=True)
            if resolved.is_relative_to(WORKSPACE) and resolved.is_file():
                available.append(str(path.relative_to(WORKSPACE)))
        except (OSError, RuntimeError):
            pass
    return {'input': value, 'status': 'mapped' if available else 'mapped-but-unavailable' if names else 'unmapped',
            'suggested': names, 'available': available}


def main():
    parser = argparse.ArgumentParser(description='Offline advisory class-to-skill mapping')
    parser.add_argument('vulnerability_class', type=nonempty)
    parser.add_argument('--technology', type=nonempty)
    args = parser.parse_args()
    print(json.dumps({'warning': 'Advisory only; authorization not assessed.',
                      'class': mapping(args.vulnerability_class, CLASS_SKILL),
                      'technology': mapping(args.technology, TECH_SKILL) if args.technology is not None else None}, indent=2))


if __name__ == '__main__':
    main()
