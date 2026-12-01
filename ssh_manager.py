"""Local desired-state reconciliation for employee SFTP public keys."""

from dataclasses import dataclass, field
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory
from typing import TypeVar


AccountId = TypeVar("AccountId")


@dataclass(frozen=True)
class Account:
    server: str
    username: str


@dataclass
class StubOkta:
    active_users: set[str] = field(default_factory=set)
    groups: dict[str, set[str]] = field(default_factory=dict)
    available: bool = True

    def members(self, group_id: str) -> set[str]:
        if not self.available:
            raise ConnectionError("Okta is unavailable")
        return self.groups.get(group_id, set()) & self.active_users


@dataclass
class StubAnsible:
    root: Path
    offline_servers: set[str] = field(default_factory=set)

    def apply(self, account: Account, keys: set[str]) -> bool:
        if account.server in self.offline_servers:
            raise ConnectionError("server is offline")

        path = self.root / account.server / account.username / "authorized_keys"
        path.parent.mkdir(parents=True, exist_ok=True)
        desired = "".join(f"{key}\n" for key in sorted(keys)).encode("ascii")
        changed = not path.exists() or path.read_bytes() != desired
        if changed:
            output = NamedTemporaryFile(dir=path.parent, delete=False)
            temporary_path = Path(output.name)
            try:
                with output:
                    output.write(desired)
                temporary_path.replace(path)
            finally:
                temporary_path.unlink(missing_ok=True)
        if path.read_bytes() != desired:
            raise OSError("authorized_keys verification failed")
        return changed


def desired_keys(
    okta: StubOkta,
    access_groups: dict[AccountId, set[str]],
    public_keys: dict[str, set[str]],
) -> dict[AccountId, set[str]]:
    """Resolve all group memberships before producing any account state."""
    group_ids = set().union(*access_groups.values())
    members = {group: okta.members(group) for group in sorted(group_ids)}
    state = {}
    for account, groups in access_groups.items():
        users = set().union(*(members[group] for group in groups))
        state[account] = set().union(*(public_keys.get(user, set()) for user in users))
    return state


@dataclass
class Reconciler:
    okta: StubOkta
    ansible: StubAnsible
    # Local equivalents of Terraform registration and the public-key registry.
    access_groups: dict[Account, set[str]]
    public_keys: dict[str, set[str]]

    def reconcile(self) -> dict[Account, str]:
        """Run after an event or on a schedule, using current identity state."""
        try:
            state = desired_keys(self.okta, self.access_groups, self.public_keys)
        except ConnectionError as error:
            return {account: f"skipped: {error}" for account in self.access_groups}

        results = {}
        for account, keys in state.items():
            try:
                changed = self.ansible.apply(account, keys)
            except OSError as error:
                results[account] = f"pending: {error}"
            else:
                action = "updated" if changed else "unchanged"
                results[account] = f"verified ({action}, {len(keys)} keys)"
        return results


def demo(root: Path) -> None:
    okta = StubOkta(
        active_users={"alice", "bob"},
        groups={"project-rw": {"alice", "bob"}, "support-rw": {"alice"}},
    )
    ansible = StubAnsible(root)
    reconciler = Reconciler(
        okta,
        ansible,
        {
            Account("sftp-east", "project_rw"): {"project-rw", "support-rw"},
            Account("sftp-west", "project_rw"): {"project-rw"},
        },
        # These strings are placeholders and cannot authenticate to a server.
        {"alice": {"ssh-ed25519 DEMO_ALICE alice"}, "bob": {"ssh-ed25519 DEMO_BOB bob"}},
    )

    def show(label: str) -> None:
        print(f"\n{label}")
        for account, result in reconciler.reconcile().items():
            print(f"  {account.server}/{account.username}: {result}")

    show("Initial project access")
    okta.groups["project-rw"].remove("alice")
    show("Membership event: Alice leaves the project, with support access in the east")
    ansible.offline_servers.add("sftp-east")
    okta.groups["support-rw"].remove("alice")
    show("Scheduled reconciliation: missed support removal, east is offline")
    ansible.offline_servers.clear()
    show("Retry: east is back online")
    show("Repeat reconciliation")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="ssh-manager-", dir=Path.cwd()) as directory:
        demo(Path(directory))
