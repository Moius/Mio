# Mio

Mio helps manage deployments, backups, and monitoring on Linux Docker hosts.

Requires Python 3.12+ and Git with SHA-256 support. Managed installs use Python 3.14.

Use a trusted deployment repository. Hooks run with the caller's privileges.

## Usage

```sh
work=$(mktemp -d)
python3 -IBS bootstrap/stage1.py new --target "$work/demo" --site demo --zone UTC
python3 -IBS bootstrap/stage1.py inspect --target "$work/demo"
```

[Apache-2.0](LICENSE)
