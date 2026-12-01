"""Exercise the running Rust portal and OpenSSH from inside the Compose network."""

from http.cookiejar import CookieJar
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
from time import monotonic, sleep
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, Request, build_opener
from uuid import uuid4


BASE = "http://web:8080"
SERVERS = ("atlas-intake", "atlas-delivery", "beacon-intake", "beacon-archive", "cypress-exchange")


def browser():
    return build_opener(HTTPCookieProcessor(CookieJar()))


def page(client, path="/", data=None):
    body = None if data is None else urlencode(data, doseq=True).encode()
    with client.open(BASE + path, body, timeout=40) as response:
        return response.read().decode()


def csrf(client):
    return re.search(r'name="csrf" value="([a-f0-9]+)"', page(client)).group(1)


def check_login(identity, server, allowed):
    result = subprocess.run([
        "sftp", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile=/public/known_hosts.{server}", "-o", "ConnectTimeout=5",
        "-i", f"/keys/{identity}", "-b", "-", f"project_east@{server}",
    ], input="pwd\n", capture_output=True, text=True, timeout=10)
    if allowed:
        assert result.returncode == 0 and "/upload" in result.stdout, result.stderr
    else:
        assert result.returncode != 0 and "Permission denied (publickey)" in result.stderr, result.stderr


def proposal_row(html, reason, project):
    return next(row for row in re.findall(r"<tr>.*?</tr>", html, re.S) if reason in row and project in row)


def wait_verified(client, reason, project):
    deadline = monotonic() + 90
    while monotonic() < deadline:
        if ">Verified</span>" in proposal_row(page(client), reason, project):
            return
        sleep(2)
    raise AssertionError(f"Proposal for {project} did not reach Verified")


def main():
    requester, reviewer = browser(), browser()
    deadline = monotonic() + 90
    while monotonic() < deadline:
        try:
            check_login("bob", "cypress-exchange", True)
            break
        except AssertionError:
            sleep(2)
    initial = page(requester)
    assert '100 users across 5 SFTP servers' in initial
    assert 'data-field="users" data-mode="request" data-multiple="true"' in initial
    assert 'alice.morgan@example.test' not in initial
    assert initial.count('data-client=') == 3
    assert 'id="servers" aria-labelledby="server-heading" hidden' in initial
    assert initial.count('name="servers"') == 5
    assert all(project in initial for project in ("Atlas Health", "Beacon Financial", "Cypress Logistics"))
    for server in SERVERS:
        check_login("bob", server, True)
    check_login("alice", "atlas-delivery", False)

    tag = uuid4().hex[:8]
    added = f"Smoke add {tag}"
    request = {"csrf": csrf(requester), "client": "Atlas Health", "users": [1],
               "servers": ["atlas-delivery", "beacon-intake"], "operation": "add", "reason": added}
    try:
        page(requester, "/proposals", request)
    except HTTPError as error:
        assert error.code == 400 and b"belong to the chosen client" in error.read()
    else:
        raise AssertionError("The portal accepted servers from different clients")
    result = page(requester, "/proposals", {**request, "servers": ["atlas-intake", "atlas-delivery"]})
    assert "Submitted 1 requests. 1 already matched" in result
    result = page(requester, "/proposals", {**request, "client": "Beacon Financial", "servers": ["beacon-intake"]})
    assert "Submitted 1 requests" in result
    check_login("alice", "atlas-delivery", False)
    queue = page(reviewer, "/role", {"csrf": csrf(reviewer), "role": "security"})
    atlas = re.search(r'formaction="(/proposals/\d+/approved)"', proposal_row(queue, added, "Atlas Health")).group(1)
    beacon = re.search(r'formaction="(/proposals/\d+/rejected)"', proposal_row(queue, added, "Beacon Financial")).group(1)
    try:
        page(requester, atlas, {"csrf": csrf(requester)})
    except HTTPError as error:
        assert error.code == 403
    else:
        raise AssertionError("Requester was able to approve a request")
    page(reviewer, beacon, {"csrf": csrf(reviewer)})
    page(reviewer, atlas, {"csrf": csrf(reviewer)})
    wait_verified(reviewer, added, "Atlas Health")
    check_login("alice", "atlas-delivery", True)
    check_login("alice", "beacon-intake", False)

    removed = f"Smoke revoke {tag}"
    page(requester, "/proposals", {"csrf": csrf(requester), "client": "Atlas Health", "users": [1], "servers": ["atlas-delivery"],
                                   "operation": "remove", "reason": removed})
    queue = page(reviewer)
    revoke = re.search(r'formaction="(/proposals/\d+/approved)"', proposal_row(queue, removed, "Atlas Health")).group(1)
    page(reviewer, revoke, {"csrf": csrf(reviewer)})
    wait_verified(reviewer, removed, "Atlas Health")
    check_login("alice", "atlas-delivery", False)
    check_login("alice", "atlas-intake", True)
    check_login("bob", "atlas-delivery", True)
    print("PASS: 100 users, five servers, role enforcement, multi-server requests, rejection, SFTP grant and revocation")


def wait_for_bob():
    deadline = monotonic() + 90
    while True:
        try:
            for server in SERVERS:
                check_login("bob", server, True)
            return
        except AssertionError:
            if monotonic() >= deadline:
                raise
            sleep(2)


def wait_for_revocation(reviewer, event_id=None):
    deadline = monotonic() + 120
    while True:
        result = page(reviewer)
        row = next((row for row in re.findall(r"<tr>.*?</tr>", result, re.S) if "Bob Rivera" in row), "")
        if "5 / 5" in row and ">Verified</span>" in row:
            if event_id:
                assert "Test fixture" in row and event_id in row
                assert all(f"{server} · " in row for server in SERVERS), row
            break
        if monotonic() >= deadline:
            raise AssertionError(f"Bob's keys were not verified on all servers: {row}")
        sleep(2)
    for server in SERVERS:
        check_login("bob", server, False)
    check_login("alice", "atlas-intake", True)


def check_offboarding():
    requester, reviewer = browser(), browser()
    wait_for_bob()

    form = {"csrf": csrf(requester), "user": 2}
    try:
        page(requester, "/okta/disable", form)
    except HTTPError as error:
        assert error.code == 403
    else:
        raise AssertionError("The requester was able to simulate an Okta disable")

    page(reviewer, "/role", {"csrf": csrf(reviewer), "role": "security"})
    result = page(reviewer, "/okta/disable", {"csrf": csrf(reviewer), "user": 2})
    assert "Okta disable queued" in result
    duplicate = page(reviewer, "/okta/disable", {"csrf": csrf(reviewer), "user": 2})
    assert "already recorded" in duplicate
    wait_for_revocation(reviewer)
    print("PASS: duplicate Okta disable deduplicated, all five servers verified, Bob denied and Alice retained access")


def check_matched_offboarding():
    wait_for_bob()
    reviewer = browser()
    page(reviewer, "/role", {"csrf": csrf(reviewer), "role": "security"})
    bob_subject = "00uFixtureBobRivera"
    event_id = str(uuid4())
    fixture = {
        "uuid": event_id,
        "eventType": "user.lifecycle.deactivate",
        "published": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "outcome": {"result": "SUCCESS"},
        "target": [{"type": "User", "id": bob_subject}],
    }
    subprocess.run(["access-portal", "okta-link", "2", bob_subject], check=True)
    with TemporaryDirectory() as directory:
        path = Path(directory) / "system-log-page.json"
        # An identical email in the payload does not match a different Okta user ID.
        unmatched = {**fixture, "uuid": str(uuid4()), "target": [
            {"type": "User", "id": "00uFixtureUnlinked", "alternateId": "bob.rivera@example.test"}
        ]}
        failed = {**fixture, "uuid": str(uuid4()), "outcome": {"result": "FAILURE"}}
        path.write_text(json.dumps([unmatched, failed]))
        subprocess.run(["access-portal", "okta-replay-fixture", path], check=True)
        for server in SERVERS:
            check_login("bob", server, True)
        path.write_text(json.dumps([fixture, fixture]))
        subprocess.run(["access-portal", "okta-replay-fixture", path], check=True)
    wait_for_revocation(reviewer, event_id)
    result = page(reviewer)
    assert result.count(event_id) == 1
    audit = page(reviewer, "/audit?" + urlencode({"user": "bob.rivera@"}))
    for event in ("Okta identity linked", "Okta event received", "Disable queued", "Access revoked in portal"):
        assert event in audit and event_id in audit
    assert audit.count("Removal verified on server") == len(SERVERS)
    for server in SERVERS:
        audit = page(reviewer, "/audit?" + urlencode({"user": "bob.rivera@", "server": server}))
        assert "Removal verified on server" in audit and event_id in audit
    print("PASS: matched Okta event removed key access on all five servers; event and per-server verification logged")


def check_manage_access():
    requester, reviewer = browser(), browser()
    try:
        page(requester, "/keys")
    except HTTPError as error:
        assert error.code == 403
    else:
        raise AssertionError("Requester can see the key inventory")
    try:
        page(requester, "/keys/refresh", {"csrf": csrf(requester), "server": "atlas-intake"})
    except HTTPError as error:
        assert error.code == 403
    else:
        raise AssertionError("Requester can queue a key read")

    page(reviewer, "/role", {"csrf": csrf(reviewer), "role": "security"})
    token = csrf(reviewer)
    page(reviewer, "/keys/refresh", {"csrf": token, "server": "atlas-intake"})
    deadline = monotonic() + 60
    while True:
        inventory = page(reviewer, "/keys?server=atlas-intake&user=Alice%20Morgan")
        if "Alice Morgan" in inventory and "SHA256:" in inventory and "Last successful read" in inventory:
            break
        if monotonic() >= deadline:
            raise AssertionError("Alice's installed key failed to appear in Manage Access")
        sleep(2)
    assert "Reason for removal" in inventory
    assert "project_east" in inventory
    assert 'data-field="users" data-mode="registered" data-multiple="true"' in inventory
    assert "avery.brooks@example.test" not in inventory

    reason = f"Inventory removal check {uuid4().hex[:8]}"
    values = {"csrf": token, "client": "Atlas Health", "servers": "atlas-intake", "users": "1", "operation": "remove"}
    try:
        page(reviewer, "/keys/proposals", values)
    except HTTPError as error:
        assert error.code == 400
    else:
        raise AssertionError("Removal was accepted without a reason")
    page(reviewer, "/keys/proposals", {**values, "reason": reason})
    row = proposal_row(page(reviewer), reason, "Atlas Health")
    assert "Another administrator must approve" in row
    action = re.search(r'formaction="(/proposals/\d+)/rejected"', row).group(1)
    try:
        page(reviewer, action + "/approved", {"csrf": token})
    except HTTPError as error:
        assert error.code == 403
    else:
        raise AssertionError("The administrator approved their own request")
    check_login("alice", "atlas-intake", True)

    added = f"Inventory addition check {uuid4().hex[:8]}"
    page(reviewer, "/keys/proposals", {**values, "users": "3", "operation": "add", "reason": added})
    row = proposal_row(page(reviewer), added, "Atlas Health")
    assert "Pending" in row and "Another administrator must approve" in row
    print("PASS: security-only installed-key inventory, reasons enforced, add/remove queued, self-approval denied")


def check_people_picker():
    requester, reviewer = browser(), browser()
    path = "/people/search?"
    search = lambda client, term, mode: json.loads(page(client, path + urlencode({"q": term, "mode": mode})))
    assert not search(requester, "a", "request")["people"]
    result = search(requester, "person-", "request")
    assert len(result["people"]) == 20 and result["more"]
    last = search(requester, "person-800@example.test", "request")["people"]
    assert [person["id"] for person in last] == [800]
    try:
        search(requester, "Avery", "registered")
    except HTTPError as error:
        assert error.code == 403
    else:
        raise AssertionError("Requester can use security-only search")
    page(reviewer, "/role", {"csrf": csrf(reviewer), "role": "security"})
    assert not search(reviewer, "person-800@example.test", "registered")["people"]
    assert search(reviewer, "person-800@example.test", "offboarding")["people"]
    results = search(reviewer, "a", "registered")
    assert not results["people"]
    reason = f"New-server batch {uuid4().hex[:8]}"
    output = page(reviewer, "/keys/proposals", {
        "csrf": csrf(reviewer), "users": list(range(3, 24)), "servers": ["atlas-delivery"],
        "client": "Atlas Health", "operation": "add", "reason": reason,
    })
    assert "Submitted 21 requests" in output
    history = page(reviewer)
    assert history.count(reason) == 21
    print("PASS: 800-user search, 20-result bound, role and eligibility filters, and 21-person batch")


def check_audit_log():
    requester, reviewer = browser(), browser()
    try:
        page(requester, "/audit")
    except HTTPError as error:
        assert error.code == 403 and b"Audit Log requires the Security role" in error.read()
    else:
        raise AssertionError("Requester can read the audit log")
    assert 'href="/audit"' in page(reviewer, "/role", {"csrf": csrf(reviewer), "role": "security"})
    for path, data, status in (("/audit", {"csrf": csrf(reviewer)}, 405), ("/audit?page=0", None, 400)):
        try:
            page(reviewer, path, data)
        except HTTPError as error:
            assert error.code == status
        else:
            raise AssertionError(f"Expected {status} from {path}")

    server, project = "cypress-exchange", "Cypress Logistics"
    filters = {"server": server.upper(), "user": "alice.morgan@", "requester": "project operator"}
    filtered = "/audit?" + urlencode({**filters, "approver": "security administrator"})
    observations = "/audit?" + urlencode({"server": server, "user": "alice.morgan@"})
    check_login("alice", server, False)
    for operation, event, allowed in (("add", "Key observed on server", True),
                                      ("remove", "Key no longer observed", False)):
        reason = f"Audit {operation} {uuid4().hex[:8]}"
        output = page(requester, "/proposals", {
            "csrf": csrf(requester), "client": project, "users": 1, "servers": server,
            "operation": operation, "reason": reason,
        })
        assert "Submitted 1 requests" in output
        assert "Request submitted" in page(reviewer, "/audit?" + urlencode(filters))
        queue = page(reviewer)
        decision = re.search(r'formaction="(/proposals/\d+/approved)"', proposal_row(queue, reason, project)).group(1)
        page(reviewer, decision, {"csrf": csrf(reviewer)})
        wait_verified(reviewer, reason, project)
        check_login("alice", server, allowed)
        rows = [row for row in re.findall(r"<tr>.*?</tr>", page(reviewer, filtered), re.S) if reason in row]
        assert len(rows) == 3 and all("Alice Morgan" in row and project in row for row in rows)
        assert all("<time " in row for row in rows)
        assert all(any(action in row for row in rows)
                   for action in ("Request submitted", "Request approved", "Server change verified"))
        deadline = monotonic() + 60
        while event not in page(reviewer, observations):
            if monotonic() >= deadline:
                raise AssertionError(f"Missing audit event: {event}")
            sleep(2)
    assert "No audit events match" in page(reviewer, "/audit?" + urlencode({**filters, "approver": "no-such-admin"}))
    print("PASS: security-only and read-only audit, combined filters, request and decision history, SFTP grant and removal")


def check_error_dialog():
    client = browser()
    token = csrf(client)

    def enhanced(path, data=None):
        body = None if data is None else urlencode(data).encode()
        request = Request(BASE + path, body, headers={"Accept": "application/json"})
        try:
            response = client.open(request, timeout=10)
        except HTTPError as error:
            response = error
        with response:
            assert response.headers.get_content_type() == "application/json"
            assert response.geturl() == BASE + path
            return response.status, json.load(response)

    assert 'id="portal-warning"' in page(client)
    assert enhanced("/keys") == (403, {"error": "Manage Access requires the Security role"})
    assert enhanced("/proposals", {"csrf": "invalid"}) == (400, {"error": "Invalid form token"})
    status, failure = enhanced("/proposals", {"csrf": token})
    assert status == 400 and "reason" in failure["error"]
    assert enhanced("/role", {"csrf": token, "role": "security"}) == (200, {"location": "/"})
    assert enhanced("/keys?server=atlas-intake") == (200, {"location": "/keys?server=atlas-intake"})
    assert enhanced("/keys?server=missing") == (404, {"error": "Unknown server"})
    try:
        page(client, "/keys?server=missing")
    except HTTPError as error:
        assert error.code == 404 and error.headers.get_content_type() == "text/html"
        assert b"<dialog" in error.read()
    else:
        raise AssertionError("Expected an HTML warning for a direct failed navigation")
    print("PASS: errors stay on the action URL, JSON powers the modal, and direct errors render as HTML")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--disable-test-bob", action="store_true", help="Disable Bob in a disposable stack")
    modes.add_argument("--matched-okta-event", action="store_true", help="Replay an Okta System Log event in a disposable stack")
    modes.add_argument("--manage-access", action="store_true", help="Check the Manage Access flow in a disposable stack")
    modes.add_argument("--people-picker", action="store_true", help="Check directory search in a disposable stack seeded with 800 users")
    modes.add_argument("--audit-log", action="store_true", help="Verify the Audit Log and perform a grant and removal in a disposable stack")
    modes.add_argument("--error-dialog", action="store_true", help="Verify modal responses and direct HTML error fallback")
    args = parser.parse_args()
    if args.error_dialog:
        check_error_dialog()
    elif args.audit_log:
        check_audit_log()
    elif args.people_picker:
        check_people_picker()
    elif args.manage_access:
        check_manage_access()
    elif args.matched_okta_event:
        check_matched_offboarding()
    elif args.disable_test_bob:
        check_offboarding()
    else:
        main()
