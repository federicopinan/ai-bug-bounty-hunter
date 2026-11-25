# Offline endpoint classification

Classify an existing `endpoints.txt` produced by `recon.sh` without starting recon or hunting:

```sh
python3 tools/scripts/classify_endpoints.py < endpoints.txt
```

Each input line must contain an HTTP status (100–599) and an absolute HTTP(S) URL, separated by whitespace. Output is one JSON object per line, in input order, with integer `status`, unchanged `url`, and ordered `classes`. Empty input produces no output. An invalid row produces an error and a nonzero exit without emitting partial results. No file is modified by the classifier.

These are keyword heuristics, not findings or proof of vulnerabilities. They can miss relevant classes or suggest irrelevant ones; ordering and the limit of three may suppress other candidates. The CLI classifies the URL as a whole and does not extract query parameter names for the separate upstream parameter-name rules. Classification does not check program scope, authorization, or whether a URL is reachable. Review scope and program rules independently before any testing. It performs no network requests or subprocesses.

The classification rules are adapted from Claude-BugHunter. See `THIRD_PARTY_CLAUDE_BUGHUNTER_LICENSE` at the project root for attribution and license terms.
