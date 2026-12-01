# SSH access management lab

## Launch on Windows

Double-click **Launch Portal.cmd** in the repository folder. With Docker Desktop installed, it starts Docker if needed, builds and starts the stack, waits for the portal, and opens your default browser.

The launcher starts the main portal at `http://localhost:8080` when an Okta secret file is configured. This mode also requires `OKTA_ISSUER` and `OKTA_CLIENT_ID`. Without an Okta secret file, the launcher starts an isolated demo at `http://localhost:8086` with its own database and SFTP servers. For an explicit demo launch, invoke `"Launch Portal.cmd" -Demo` from Command Prompt.

Optional settings go in `%USERPROFILE%\.ssh_access_portal.json` as a JSON object using the same names as the Compose environment variables. Set `JIRA_ENABLED` to `"1"` and provide the Jira destination settings below to enable Jira. Set `OKTA_LOG_ENABLED` to `"1"` and provide the System Log configuration from the [Okta setup](portal/OKTA.md) to start offboarding polling. Store only credential file paths in this profile. Environment variables take precedence over its values.

## Approval portal with five SFTP servers

**Manage Access** is available to security administrators. Select a server or search for a person to see observed SSH key fingerprints and their registered owners. Each server shows the time of its last successful read, and a failed or stale read is labeled. **Read keys** queues a read-only refresh. Use **+ Add access** on a server or **− Remove** beside an installed member, and enter the reason. A different security administrator must approve the request before any access changes.

The person picker searches by name or email after two characters and returns up to 20 matches at a time. In **Add access** and the requester form, selected people stay selected across searches. Enter one reason for the batch and submit up to 100 people at a time.

Start the Rust portal, PostgreSQL, the reconciliation worker, and five local OpenSSH servers:

```powershell
docker compose -f compose.portal.yaml up -d --build
```

Open [the portal](http://127.0.0.1:8080). The lab seeds 100 synthetic users and public keys across three client projects. Alice starts with access to Atlas Health Intake. Bob starts with access to all five servers. You can request changes for any seeded user. Alice and Bob have disposable private keys in the lab so you can test SFTP authentication yourself.

To run the portal with Okta sign-in and server-enforced group roles, use the Compose override and secret-file setup in [Okta developer setup](portal/OKTA.md#enable-sso-in-the-local-portal).

1. As **Project operator**, search for and select a client to reveal its servers. Select users and servers, choose **Add access** or **Remove access**, enter a reason, and submit. Each selected user/server pair becomes a request unless it already matches the desired access or has a pending request. Switching clients clears the server selection.
2. Switch the demo role to **Security administrator** and approve or reject each request. PostgreSQL stores the public keys, approved grants, reasons, decisions, and deployment status. The directory is seeded locally in place of an Okta integration.
3. Select **Refresh status** to see the result. The Rust worker applies approved changes using Ansible and marks them verified after checking the server files. Failed deployments retry. A later decision for the same pair can supersede an earlier approval that never reached the server.

### Jira Cloud tickets

The optional Jira worker creates one issue per submitted batch. The description includes the action, client, requester, time, reason, every accepted user/server pair, and an authenticated portal link. Pairs skipped by the portal are omitted. The Security role can still approve or reject individual changes in the portal while ticket delivery is pending.

Use a restricted Jira project whose members are authorized to see the requester, user emails, server names, and request reasons. Give the integration account permission to browse that project and create its chosen issue type. Jira Cloud needs the integration account email and a site API token for [basic authentication](https://developer.atlassian.com/cloud/jira/platform/basic-auth-for-rest-apis/). Store the token in a private file outside the repo and point `JIRA_API_TOKEN_FILE` at the file. The file accepts a bare token or a single `JIRA_API_TOKEN=...` entry.

Set `JIRA_ORIGIN` to the Jira site origin, `JIRA_EMAIL` to the integration account email, and `JIRA_PORTAL_ORIGIN` to the portal origin reviewers can reach. For Okta deployments use the same origin as `PORTAL_ORIGIN`.

- For Jira Service Management, set `JIRA_SERVICE_DESK_ID` and `JIRA_REQUEST_TYPE_ID` to the numeric IDs of the desk and the request type. Use a request type that accepts summary and description and supplies defaults for any other required fields. Confirm that tickets of this type match the target queue's filter. The queue number in the agent URL is separate from both IDs.
- For a Jira project issue, set `JIRA_PROJECT_KEY` and `JIRA_ISSUE_TYPE_ID` to the project key and numeric issue type ID.

Apply the schema and start the services with the Jira override.

```powershell
docker compose -f compose.portal.yaml -f compose.okta.yaml -f compose.jira.yaml run --rm --no-deps seed
docker compose -f compose.portal.yaml -f compose.okta.yaml -f compose.jira.yaml up -d --build
```

Start accepting requests after the Jira worker is running. Requests made before the override was enabled do not generate tickets. The request page shows the issue key, queued status, or a delivery review notice. If Jira returns a rate limit, the worker retries. For other failures, review the worker log and the `jira_requests` record. Search the Jira project for the portal request ID before requeueing an uncertain submission. If Jira already created the ticket, record its key and set the state to `sent`. After confirming no ticket exists and correcting the cause, set the state to `pending` and `retry_at` to the current time.

### Offboarding

In the security role, open **Offboarding** and use **Simulate Okta disable** with a disposable lab user. The Rust worker removes all that user's grants, rejects pending requests, and prioritizes a verified rewrite of the managed key files on **every** server. The deadline is eight elapsed hours from the disable timestamp. The panel shows the deadline, verified server count, outstanding servers, and overdue or late completion. An unreachable server stays outstanding until the worker can verify it. The public-key registry remains available for auditing. Existing SFTP sessions are outside this lab's key-removal workflow.

See [Okta developer setup](portal/OKTA.md) for provisioning a free tenant and preparing real login, RBAC, and lifecycle-event integration.

The role selector is demo authentication. The portal binds to `127.0.0.1`, and the five SFTP ports and PostgreSQL are reachable only on the Compose network. The earlier single-server lab below still runs independently. As with the single-server lab, key revocation applies to new SSH sessions.

Run the portal integration check after the five servers show **Verified**. It submits sample requests through HTTP, checks that the operator cannot approve them, and verifies approval, rejection, and revocation using real SFTP logins. The check leaves the original grants in place and retains its sample decisions in the audit history.

```powershell
docker compose -f compose.portal.yaml exec worker python3 -m portal.smoke
docker compose -f compose.portal.yaml logs -f worker
```

Stop the portal with `docker compose -f compose.portal.yaml down`. The PostgreSQL volume preserves the review history between runs. Add `--volumes` only when you want to discard the portal database and generated lab keys.

## Single-server reconciliation demo

This POC takes a stubbed Okta membership snapshot, computes each SFTP account's complete set of public keys, and applies and verifies the files with Ansible over SSH. A real OpenSSH server hosts two SFTP-only accounts with separate chroots and writable upload directories. Docker generates disposable Ed25519 keys for Alice, Bob, and the Ansible administrator. The SFTP server gets the administrator's public key and presents its own host key, which the controller pins.

## Run the end-to-end demo

With Docker Desktop running Linux containers, or with Docker Engine and Compose v2, run from this directory. The first build downloads the Debian image and packages. The lab needs no Okta account or credentials.

```powershell
docker compose run --build --rm controller
```

The demo verifies a real upload and download. It then removes Alice's project-group membership and checks that a new west login is denied while her support-group grant still allows east login. It simulates an unavailable Okta snapshot and checks that Alice can still log in to east. It then removes her support grant and checks that both logins are denied while Bob keeps access. The final snapshot deactivates both users and verifies empty key files and denied logins. Each denial check requires an OpenSSH public-key authentication error.

## Apply individual snapshots

```powershell
docker compose run --rm controller sh lab/reconcile.sh initial
docker compose run --rm controller sh lab/reconcile.sh project-removed --check
docker compose run --rm controller sh lab/reconcile.sh project-removed
docker compose logs sftp
```

Use `initial` again to restore the initial grants after the demo. Edit [the Okta fixtures](lab/okta-fixtures.json) to try other memberships and [the inventory registration](lab/inventory-registration.json) to change the group-to-account mapping. An empty group is an explicit revocation. An unavailable snapshot or missing mapped group stops reconciliation before Ansible writes any files. Check mode previews changes.

The [reconciliation playbook](ansible/reconcile.yml) writes root-owned files. The [verification playbook](ansible/verify.yml) checks ownership, permissions, and SHA-256 checksums. The administrator uses a separate key file outside the set managed by those playbooks. The lab uses a generated root login for Ansible inside the disposable server. It publishes port 2222 on `127.0.0.1` by default. Set `SFTP_PORT` to choose another host port.

To open an interactive SFTP session as Alice after applying `initial`, run this from the same directory:

```powershell
docker compose run --rm controller sftp -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/public/known_hosts -i /keys/alice project_west@sftp
```

The lab reconciles on demand and demonstrates revocation for new logins. Existing sessions continue until they close. Stop the lab with `docker compose down`. To also discard the generated test keys and all lab container data, use `docker compose down --volumes`.

## Python-only checks

```powershell
python -B -m unittest -v
python ssh_manager.py
```
