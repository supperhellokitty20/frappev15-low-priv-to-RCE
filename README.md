# Frappe Auth-to-RCE Chain Writeup

This repository documents and automates a validated exploit chain against a local ERPNext/Frappe `v15.47.0` lab. The chain starts from a low-privileged authenticated `Website User`, achieves admin takeover through an authenticated SQL injection and password reset flow, then reaches code execution through `CVE-2025-30213`.

For the SQL injection stage, the public advisory that best matches the validated `search_widget`-based issue on `v15.47.0` is `CVE-2025-55731` (`GHSA-5p8f-568f-vfq2`), an authenticated SQL injection affecting Frappe versions before `15.74.2`.

The included [`solve.py`](./solve.py) reproduces the full path end to end on the local challenge setup.

## Chain Overview

1. Log in as any non-Guest low-privileged user.
2. Reach `frappe.desk.search.search_widget`.
3. Use raw list `filters` as a boolean SQL injection primitive (`CVE-2025-55731`).
4. Trigger a public password reset for `admin@local.host`.
5. Blind-extract the reset token from `tabEmail Queue`.
6. Redeem the token through public `update_password()`.
7. Abuse `CVE-2025-30213` to export attacker-controlled Python into `frappe/utils`.
8. Call the newly exported whitelisted method and confirm controlled code execution.

## Repository Layout

- [`first-half-chain-repro.md`](./first-half-chain-repro.md): validated low-priv user to admin takeover path.
- [`second-half-chain-repro.md`](./second-half-chain-repro.md): validated post-admin path from package export to RCE.
- [`solve.py`](./solve.py): full exploit script that automates the complete chain.
- [`docker-compose.yml`](./docker-compose.yml): local lab stack for spinning up ERPNext/Frappe and its dependencies.
- [`.env`](./.env): environment variables used by the local Docker Compose setup.

## Environment Assumptions

The current PoC defaults are tuned for the local lab used during validation:

- Frappe version: `v15.47.0`
- Base URL: `http://127.0.0.1:8000`
- Low-priv user: `portal@example.com / Portal123!`
- Target account: `admin@local.host`
- New admin password after takeover: `ResetChain123!`

## Local Test Setup

The repository also includes a Docker-based lab setup:

- [`docker-compose.yml`](./docker-compose.yml)
- [`.env`](./.env)

This stack provisions MariaDB, Redis, MailHog, and ERPNext/Frappe helper containers for local testing.

Important note:

- The writeup and exploit notes describe a chain validated on `v15.47.0`.
- The current [`.env`](./.env) sets `ERPNEXT_VERSION=v15.40.0`.

If you want the Docker lab to match the documented validation target exactly, update [`.env`](./.env) before bringing the stack up.

## Usage

Run the full chain with the default lab settings:

```bash
python3 solve.py
```

Override target details as needed:

```bash
python3 solve.py \
  --base-url http://127.0.0.1:8000 \
  --low-user portal@example.com \
  --low-pass 'Portal123!' \
  --target-user admin@local.host \
  --new-password 'ResetChain123!'
```

The script prints the recovered reset token, the generated `frappe.utils.<fresh>` module path, the created package release name, and the final method output.

## Notes

- The first half of the chain requires an authenticated non-Guest session. It is not a Guest-only path on this lab.
- The second half relies on the package export behavior described in [`second-half-chain-repro.md`](./second-half-chain-repro.md), with traversal placed in `Module Def.module_name`.
- Fresh module names are used to avoid Python import cache collisions during repeated runs.

## Intended Scope

This repository is written as a challenge writeup and local reproduction aid. It is meant for controlled lab or CTF-style environments where the target setup matches the documented assumptions.
