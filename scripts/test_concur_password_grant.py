import argparse
import json
import os
import sys
import getpass
import requests


def _build_parser():
    parser = argparse.ArgumentParser(
        description="Test Concur password grant with multiple usernames."
    )
    parser.add_argument(
        "--base-url",
        default=os.getenv("CONCUR_BASE_URL"),
        help="Concur base URL, e.g. https://us2.api.concursolutions.com",
    )
    parser.add_argument(
        "--client-id",
        default=os.getenv("CONCUR_CLIENT_ID"),
        help="Concur client ID (OAuth app)",
    )
    parser.add_argument(
        "--client-secret",
        default=os.getenv("CONCUR_CLIENT_SECRET"),
        help="Concur client secret (OAuth app)",
    )
    parser.add_argument(
        "--password",
        default=os.getenv("CONCUR_PASSWORD"),
        help="Account password (or set CONCUR_PASSWORD)",
    )
    parser.add_argument(
        "--username",
        action="append",
        required=True,
        help="Username to test (repeat for multiple)",
    )
    parser.add_argument("--timeout", type=int, default=30)
    return parser


def _require(value, name):
    if not value:
        print(f"Missing required value: {name}", file=sys.stderr)
        sys.exit(2)
    return value


def main():
    args = _build_parser().parse_args()

    base_url = _require(args.base_url, "base-url or CONCUR_BASE_URL")
    client_id = _require(args.client_id, "client-id or CONCUR_CLIENT_ID")
    client_secret = _require(args.client_secret, "client-secret or CONCUR_CLIENT_SECRET")
    password = args.password or getpass.getpass("Concur password: ")

    token_url = f"{base_url.rstrip('/')}/oauth2/v0/token"

    session = requests.Session()
    session.headers.update({"Accept": "application/json"})

    for username in args.username:
        payload = {
            "client_id": client_id,
            "client_secret": client_secret,
            "grant_type": "password",
            "username": username,
            "password": password,
        }

        print("\n=== Testing username ===")
        print(username)

        try:
            resp = session.post(token_url, data=payload, timeout=args.timeout)
        except requests.RequestException as exc:
            print(f"Request failed: {exc}")
            continue

        print(f"Status: {resp.status_code}")
        try:
            data = resp.json()
            print(json.dumps(data, indent=2))
        except ValueError:
            print(resp.text[:2000])


if __name__ == "__main__":
    main()
