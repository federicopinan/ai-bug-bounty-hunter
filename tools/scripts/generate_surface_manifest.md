# Offline endpoints manifest

Generate a schema 1.0 advisory from an explicit target label and a local `endpoints.txt` produced by `recon.sh`:

```sh
python3 -B tools/scripts/generate_surface_manifest.py example.test path/to/endpoints.txt
```

The script reads the whole file and prints JSON to stdout only after validation. Each line must contain an HTTP status (100–599), one space, and an absolute HTTP(S) URL; an empty file is valid. It does not perform network requests, run subprocesses, or write files. Hosts are grouped case-insensitively, retaining the first URL observed per host, then ranked and sorted deterministically.

Both `subdomains` and `live` count **only distinct URL hosts observed in the supplied endpoints**; they are not a complete enumeration or recon result. No DNS resolution, scope verification, or authorization is inferred. Duplicate-host URLs beyond the first are not represented. Status values are validated but not included in the output. Unknown resolved counts and bug classes are omitted. This is not full upstream producer parity.

**The raw JSON may contain credentials or other sensitive information** from the input URLs or target. Handle stdout and any saved copy accordingly. The separate `surface_manifest.py` viewer redacts recognizable patterns, but redaction is best-effort and cannot guarantee all secrets are found. This output is an unverified advisory, not a finding or permission to test.

The host priority hints and rationales are adapted from `Claude-BugHunter/cbh/cli.py` (MIT); see `THIRD_PARTY_CLAUDE_BUGHUNTER_LICENSE` at the repository root for attribution and license terms.
