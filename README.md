# aetherproof-verify

Offline verifier for the signed manifests of the AetherCode API.

AetherCode writes Python code and checks it before returning it: syntax, static analysis, and an import in a sandbox.
When the code passes, the API signs a record of the check, the manifest, with an Ed25519 key. This package checks such a
manifest on your own machine. It makes no network calls.

## Install

```bash
pip install aetherproof-verify
```

Python 3.10 or later. The files on PyPI are built by GitHub Actions in this repository and published with
[attestations](https://docs.pypi.org/attestations/) that name the repository and workflow.

## Use

```bash
curl -o manifest.json https://api.aetherlang.online/v1/manifests/REQUEST_ID
curl -o key.pem https://keys.aetherlang.online/signing-key.pub
aetherproof-verify check --manifest manifest.json --pubkey key.pem \
  --fingerprint sha256:f95a45bdc15db8f6ef61fa853366e860726aefe16474e943ebe79b132a17e022
```

`REQUEST_ID` is the `request_id` of your API answer. Manifests stay online for 90 days, so keep a copy if you need one for
longer. Compare the `request_id` that the command prints with your own: a valid manifest of another request is also valid.

`--fingerprint` is optional but recommended. Without it, the manifest is checked against whatever key file you pass.

From Python:

```python
from pathlib import Path
from aetherproof_verify.__main__ import check

exit_code = check(Path("manifest.json"), Path("key.pem"), expected_fpr=None)
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The signature is valid, and the key has the expected fingerprint |
| `1` | The signature is missing or does not match the manifest |
| `2` | Another key: the manifest, the key file and `--fingerprint` do not agree |
| `3` | The file is not an AetherProof v1 manifest |
| `4` | The manifest or the key cannot be read |

## What it checks

1. The manifest has exactly the fields of `aetherproof-v1`; unknown fields are rejected. The file can be the bare manifest or
   the answer of the API, which wraps it.
2. The SHA-256 of the raw public key is the fingerprint in the manifest and, if given, the one you expect.
3. The Ed25519 signature matches the manifest without its `signature` field, in the canonical form of RFC 8785 (JCS).

## What a valid signature does not show

- It shows what was signed and by which key. It does not show that the code is correct or safe.
- Not every answer has a manifest. Answers marked `unverifiable` were not checked and have none.
- A manifest with `verify_status: red` is about code that failed the checks.
- A manifest holds SHA-256 hashes of the prompt, the answer and the code, not the texts.
- You trust the key when you accept its fingerprint. Compare it with a source other than this file, such as
  https://keys.aetherlang.online.

## Development

```bash
git clone https://github.com/contrario/aetherproof-verify
cd aetherproof-verify
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && pytest
```

A tag `v` + version starts the release workflow, which publishes to TestPyPI and then to PyPI.

## Contact

support@aetherlang.online. Please report security problems there, not in a public issue.

Apache License 2.0, see [LICENSE](./LICENSE).
