# Operations Runbook (Foundation)

## Local verification before release

```bash
make ci
```

## Interpreting virtual-hardware results

- Descriptor validation failures are blocking.
- Simulator scenario failures are blocking.
- Missing QEMU/Renode is reported in logs; only fail when a job explicitly requires those binaries.

## Security incidents

1. Rotate exposed credentials/keys.
2. Run `make security-check`.
3. Follow vulnerability reporting in `SECURITY.md`.
