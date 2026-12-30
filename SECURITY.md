# Security policy

vdrv is experimental, and its cryptography has not been independently audited. Reports are welcome.

## Reporting a vulnerability

Please do not open a public issue. Use [private vulnerability reporting](https://github.com/randstev/vdrv/security/advisories/new): only the maintainer will see the report.

Useful to include:

- the version or commit, the OS and the file system;
- what an attacker needs: a copy of the image, the ability to change it, or a key;
- steps or a small program that reproduce the problem. Do not attach images with real data or real passwords.

Fixes are made for the latest version only.

## What counts

The [threat matrix](docs/threats.md) says what the library protects against. A vulnerability is anything that breaks a row marked "Protected", or a threat that is missing there. Among other things:

- learning file contents, names or sizes without a key;
- changing an image without a key and without detection;
- a crash, a hang or excessive memory use when opening an image from someone else.

Rows marked "Accepted", and the limits stated in rows marked "Partial", are known. Ideas for improving them are welcome as ordinary issues.
