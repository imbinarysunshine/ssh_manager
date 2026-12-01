"""Translate an Okta fixture and generated public keys into Ansible inputs."""

import argparse
import json
from pathlib import Path
import sys

from ssh_manager import StubOkta, desired_keys


def main():
    lab = Path(__file__).resolve().parent
    fixtures = json.loads((lab / "okta-fixtures.json").read_text(encoding="utf-8"))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=fixtures)
    parser.add_argument("--public-dir", type=Path, default=Path("/public"))
    args = parser.parse_args()

    profile = fixtures[args.profile]
    if not profile.get("available", True):
        parser.exit(1, "Okta stub is unavailable. No desired state was generated.\n")

    groups = {group: set(users) for group, users in profile["groups"].items()}
    inventory = json.loads((lab / "inventory-registration.json").read_text(encoding="utf-8"))
    unknown_groups = set().union(*inventory.values()) - groups.keys()
    if unknown_groups:
        parser.exit(1, f"Okta snapshot lacks registered groups: {', '.join(sorted(unknown_groups))}\n")

    okta = StubOkta(set(profile["active_users"]), groups)
    registered_keys = {}
    for user in sorted(okta.active_users):
        path = args.public_dir / f"{user}.pub"
        try:
            key = path.read_text(encoding="ascii").rstrip("\r\n")
        except (OSError, UnicodeError) as error:
            parser.exit(1, f"Could not load the public key for {user}: {error}\n")
        if not key.startswith("ssh-ed25519 ") or len(key.splitlines()) != 1:
            parser.exit(1, f"Expected one Ed25519 public key for {user}\n")
        registered_keys[user] = {key}

    access_groups = {account: set(group_ids) for account, group_ids in inventory.items()}
    state = desired_keys(okta, access_groups, registered_keys)
    json.dump({"managed_keys": {account: sorted(keys) for account, keys in state.items()}}, sys.stdout)
    print()


if __name__ == "__main__":
    main()
