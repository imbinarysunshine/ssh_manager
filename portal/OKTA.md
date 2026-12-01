# Okta developer setup

## Create a test tenant

1. Open [Okta’s Integrator Free Plan signup](https://developer.okta.com/signup/) and register with a unique business email. Follow the activation email, save the `https://integrator-….okta.com` domain, and enroll your administrator authenticators. [Okta org setup](https://developer.okta.com/docs/guides/set-up-org/main/)
2. Use a small set of dedicated test users. The plan allows 10 active users and can deactivate after 90 consecutive days without sign-in. Continue using the local lab to test the 100-user workload. [Integrator Free Plan limits](https://developer.okta.com/docs/reference/org-defaults/)

## Configure SSO and RBAC

1. Under **Directory → Groups**, create `SFTP-Portal-Requesters` and `SFTP-Portal-Security`. Create separate test identities for those roles and keep one unassigned identity for a denial check. [Groups and users](https://developer.okta.com/docs/guides/set-up-org/main/)
2. In **Applications → Applications**, create an **OIDC Web Application** and assign only those groups. Use Authorization Code and register `http://localhost:8080/oidc/callback` exactly. Record the org issuer, client ID, and client secret. [OIDC web app setup](https://developer.okta.com/blog/integrator-setup) · [Authorization Code flow](https://developer.okta.com/docs/guides/implement-grant-type/main/)
3. In the integration’s **Sign On** settings, configure the `groups` claim in the ID token. Restrict it to the two portal groups with `^SFTP-Portal-(Requesters|Security)$`. The portal requests `openid email groups`. [Okta groups claims](https://developer.okta.com/docs/guides/customize-tokens-groups-claim/main/)

## Enable SSO in the local portal

Add a test user to one of the portal groups before trying to sign in. Keep a test account in the requester group and a separate account in the security group when checking both roles.

In the app's **General → Client Credentials** section, locate the client secret and save it in a user-private text file outside this workspace. Use either the raw secret or a single `OKTA_CLIENT_SECRET=…` entry. Do not paste it into chat, commit it, or pass it on a command line. Set the file path in PowerShell and add the Compose override:

```powershell
$env:OKTA_ISSUER = 'https://your-org.okta.com'
$env:OKTA_CLIENT_ID = 'your-oidc-client-id'
$env:OKTA_SECRET_FILE = 'C:\path\to\private\okta-sftp-client-secret.txt'
docker compose -f compose.portal.yaml -f compose.okta.yaml up -d --build
```

Open [the portal on localhost](http://localhost:8080) and choose **Sign in with Okta**. If you change `PORTAL_ORIGIN`, register the exact callback for that origin as well.

The Rust portal uses Authorization Code with PKCE, validates the ID token, and derives the role on the server. The security group takes precedence if a test user belongs to both groups. Accounts with neither portal group are denied. In Okta mode the demo role switch and disable simulator are unavailable. Portal sessions expire no later than the ID token expiration or one hour after sign-in. Signing out ends the portal session. The browser can still have an Okta session.

## Test offboarding against the tenant

For local development, the Rust poller reads successful `user.lifecycle.deactivate` and `user.lifecycle.suspend` events from the Okta System Log. It durably records the source event ID, target user ID, occurrence time, and matched portal account in PostgreSQL. The worker removes matched grants and logs the verified time for every server. Unmatched events are recorded without revoking access. Matching uses the issuer and immutable Okta user ID, never the email. [Okta event types](https://developer.okta.com/docs/reference/api/event-types/) · [System Log API](https://developer.okta.com/docs/reference/system-log-query/)

Give a disposable portal user access first. Link their numeric portal directory ID to the disposable Okta account’s `00u…` ID before suspending the account. Apply the additive database migration and run these commands from the workspace. This example keeps the SSO override enabled on the web container. The System Log secret file can contain a raw token or `OKTA_SECURITY_LOG_TOKEN=…`. Use `SSWS` for an Okta API token. Use `Bearer` for an OAuth access token with `okta.logs.read` and arrange for refresh before it expires. [Okta API tokens](https://developer.okta.com/docs/guides/create-an-api-token/main/) · [OAuth service app setup](https://developer.okta.com/docs/guides/implement-oauth-for-okta-serviceapp/main/)

```powershell
docker compose -f compose.portal.yaml run --rm --no-deps seed
$env:OKTA_SECRET_FILE = 'C:\path\to\private\okta-sftp-client-secret.txt'
$env:OKTA_LOG_SECRET_FILE = 'C:\path\to\private\okta-system-log.txt'
$env:OKTA_LOG_AUTH_SCHEME = 'SSWS'
docker compose -f compose.portal.yaml -f compose.okta.yaml -f compose.okta-log.yaml up -d --build --no-deps web worker okta-log
docker compose -f compose.portal.yaml -f compose.okta.yaml -f compose.okta-log.yaml exec okta-log access-portal okta-link PORTAL_USER_ID OKTA_USER_ID
```

On its first run, the poller starts five minutes in the past to allow for clock differences. It persists Okta’s pagination cursor across restarts. Suspend the disposable account only after the poller is running and the link is in place. Measure from the Okta event timestamp through the latest server verification. The portal’s **Offboarding** tab displays the event source and the verification time for each server. The poller leaves approvals and SFTP enforcement to the existing worker.
