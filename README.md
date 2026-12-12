An RRSIG line names the covered type, the signature times, the signer, and the Base64 signature.

![Checks](https://github.com/bde-labs/rrsig-rr-check/actions/workflows/checks.yml/badge.svg) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![MIT](https://img.shields.io/badge/license-MIT-blue)

Run a sample directly:

```sh
uvx --from git+https://github.com/bde-labs/rrsig-rr-check rrsig-rr-check samples/clean-rrsig.txt
pipx install git+https://github.com/bde-labs/rrsig-rr-check
python3 -B -m rrsig_rr_check samples/clean-rrsig.txt
```

The last command prints:

```text
type 1 A
algorithm 15 ED25519
labels 3
ttl 3600
expiration date 20300101000000
inception date 20200101000000
key-tag 1234
signer zone.test.
signature-octets 64
```

## What it checks

The checker reads one saved presentation line, validates its fields and Base64, and reports type and algorithm status. Published signature lengths for algorithms 13, 14, 15, and 16 are 64, 96, 64, and 114 octets respectively.

## Scope and non-goals

The checker works offline. It does not verify the signature or compare the two times. A 14-digit stamp is not checked against the length of the month. The input has no owner, TTL, class, or comment before the RRSIG fields.

## Contributing

Issues, fixtures, and pull requests are welcome. Run `bash check` before submitting changes.
