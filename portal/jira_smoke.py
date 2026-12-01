"""Exercise Jira delivery against a local HTTP fixture in a disposable portal stack."""

from base64 import b64encode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from queue import Queue
import re
from subprocess import Popen
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep
from urllib.error import HTTPError
from uuid import uuid4

from portal.smoke import browser, csrf, page


def main():
    service_desk = "--service-desk" in sys.argv
    deliveries = Queue()

    class JiraFixture(BaseHTTPRequestHandler):
        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            deliveries.put((self.path, self.headers["Authorization"], payload))
            if not getattr(self.server, "rate_limited", False):
                self.server.rate_limited = True
                self.send_response(429)
                self.send_header("Retry-After", "1")
                self.end_headers()
                return
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"issueKey":"SFTP-123"}' if service_desk else b'{"key":"SFTP-123"}')

    requester, security = browser(), browser()
    page(security, "/role", {"csrf": csrf(security), "role": "security"})
    submitter = security if service_desk else requester
    submit_path = "/keys/proposals" if service_desk else "/proposals"
    requester_name = "Security administrator" if service_desk else "Project operator"
    reason = f"Jira integration check {uuid4().hex}"
    users = [1, 93, 94] if service_desk else [1, 98, 99]
    request = {"csrf": csrf(submitter), "client": "Atlas Health", "users": users,
               "servers": "atlas-intake", "operation": "add", "reason": reason}
    result = page(submitter, submit_path, request)
    assert "Submitted 2 requests. 1 already matched" in result
    path = re.search(r'data-jira-status="(/request/\d+)/jira"', result).group(1)
    assert "Creating the Jira ticket" in result
    assert json.loads(page(submitter, path + "/jira")) == {"state": "pending", "key": None, "url": None}
    assert reason in page(submitter, path)
    assert ("Another administrator must approve" if service_desk else "Approve") in page(security, path)
    try:
        page(requester, "/request/9223372036854775807")
    except HTTPError as error:
        assert error.code == 404
    else:
        raise AssertionError("The portal accepted a nonexistent request")
    if service_desk:
        try:
            page(requester, path + "/jira")
        except HTTPError as error:
            assert error.code == 404
        else:
            raise AssertionError("Unrelated requester could read Jira ticket metadata")
    assert "Submitted 0 requests." in page(submitter, submit_path, request)

    with TemporaryDirectory() as directory, ThreadingHTTPServer(("127.0.0.1", 0), JiraFixture) as fixture:
        thread = Thread(target=fixture.serve_forever, daemon=True)
        thread.start()
        token = Path(directory, "token")
        token.write_text("fixture-token\n")
        env = dict(os.environ, JIRA_ORIGIN=f"http://127.0.0.1:{fixture.server_port}",
                   JIRA_PORTAL_ORIGIN="https://portal.example.test", JIRA_EMAIL="fixture@example.test",
                   JIRA_PROJECT_KEY="SFTP", JIRA_ISSUE_TYPE_ID="10001", JIRA_TOKEN_FILE=str(token))
        env.update(JIRA_SERVICE_DESK_ID="9" if service_desk else "",
                   JIRA_REQUEST_TYPE_ID="36" if service_desk else "")
        worker = Popen(["access-portal", "jira-worker"], env=env)
        try:
            first, second = deliveries.get(timeout=20), deliveries.get(timeout=20)
            assert first == second
            endpoint, auth, payload = second
            assert auth == "Basic " + b64encode(b"fixture@example.test:fixture-token").decode()
            if service_desk:
                assert endpoint == "/rest/servicedeskapi/request"
                assert payload["serviceDeskId"] == "9" and payload["requestTypeId"] == "36" and payload["isAdfRequest"]
                fields = payload["requestFieldValues"]
                emails = ("riley.brooks@", "riley.chen@")
            else:
                assert endpoint == "/rest/api/3/issue"
                fields = payload["fields"]
                assert fields["project"] == {"key": "SFTP"} and fields["issuetype"] == {"id": "10001"}
                emails = ("riley.kim@", "riley.lee@")
            description = fields["description"]
            assert description["type"] == "doc" and description["version"] == 1
            assert description["content"][0]["content"][0]["marks"][0]["attrs"]["href"] == "https://portal.example.test" + path
            serialized = json.dumps(description, ensure_ascii=False)
            assert all(value in serialized for value in (reason, "Add SFTP access", "Atlas Health",
                                                         requester_name, *emails, "atlas-intake"))
            assert len(description["content"][-1]["content"]) == 2
            assert "alice.morgan@" not in serialized and "fixture-token" not in serialized
            deadline = monotonic() + 10
            while "SFTP-123" not in page(security, path) and monotonic() < deadline:
                sleep(0.2)
            assert "View Jira ticket SFTP-123" in page(security, path)
            assert json.loads(page(submitter, path + "/jira"))["url"].endswith("/browse/SFTP-123")
            sleep(2.2)
            assert deliveries.empty(), "Jira received another POST after the ticket was stored"
        finally:
            worker.terminate()
            worker.wait(timeout=10)
            fixture.shutdown()
    print("PASS: authenticated request link, correct ticket body, one batch, and safe rate-limit retry")


if __name__ == "__main__":
    main()
