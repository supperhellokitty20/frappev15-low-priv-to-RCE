#!/usr/bin/env python3
from __future__ import annotations

import argparse

from solve  import FrappeClient, create_doc, get_csrf_token, login


DEFAULT_BASE_URL = "http://127.0.0.1:8000"
DEFAULT_ADMIN_USER = "admin@local.host"
DEFAULT_ADMIN_PASS = "trallalalal"
DEFAULT_LOW_USER = "portal@example.com"
DEFAULT_LOW_PASS = "Portal123!"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Create a low-priv Website User on the local ERPNext lab."
    )
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help="Base target URL")
    parser.add_argument(
        "--admin-user",
        default=DEFAULT_ADMIN_USER,
        help="Bootstrap admin user",
    )
    parser.add_argument(
        "--admin-pass",
        default=DEFAULT_ADMIN_PASS,
        help="Bootstrap admin password",
    )
    parser.add_argument(
        "--low-user",
        default=DEFAULT_LOW_USER,
        help="Website User email to create",
    )
    parser.add_argument(
        "--low-pass",
        default=DEFAULT_LOW_PASS,
        help="Password for the Website User",
    )
    args = parser.parse_args()

    admin = FrappeClient(args.base_url)
    login(admin, args.admin_user, args.admin_pass)
    csrf_token = get_csrf_token(admin)

    first_name = args.low_user.split("@", 1)[0].replace(".", " ").replace("_", " ").title() or "Portal"

    try:
        create_doc(
            admin,
            csrf_token,
            "User",
            {
                "doctype": "User",
                "email": args.low_user,
                "first_name": first_name,
                "user_type": "Website User",
                "send_welcome_email": 0,
                "new_password": args.low_pass,
            },
        )
        print(f"created_user={args.low_user}")
    except Exception as exc:
        message = str(exc)
        if "DuplicateEntryError" not in message and "already exists" not in message:
            raise
        print(f"user_exists={args.low_user}")

    low = FrappeClient(args.base_url)
    login(low, args.low_user, args.low_pass)
    print(f"low_user={args.low_user}")
    print(f"low_pass={args.low_pass}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
