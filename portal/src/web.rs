use crate::oidc::{Okta, Pending};
use anyhow::{anyhow, Result};
use minijinja::{context, AutoEscape, Environment};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::Read,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use tiny_http::{Header, Method, Request, Response, Server};

#[derive(Clone)]
struct Session {
    csrf: String,
    security: bool,
    flash: Option<String>,
    expires: Instant,
    principal: Option<String>,
    actor_id: Option<String>,
    pending: Option<(Pending, String)>,
}

type Sessions = Mutex<HashMap<String, Session>>;
type Form = HashMap<String, Vec<String>>;

fn token() -> String {
    format!("{:032x}", rand::random::<u128>())
}

fn open_session(request: &Request, sessions: &Sessions) -> (String, Session, bool) {
    let cookie = request
        .headers()
        .iter()
        .find(|h| h.field.equiv("Cookie"))
        .and_then(|h| {
            h.value
                .as_str()
                .split(';')
                .find_map(|part| part.trim().strip_prefix("portal="))
        });
    let mut store = sessions.lock().unwrap();
    let now = Instant::now();
    store.retain(|_, session| session.expires > now);
    if let Some(id) = cookie {
        if let Some(session) = store.get_mut(id) {
            let snapshot = session.clone();
            if request.method() == &Method::Get
                && !wants_json(request)
                && request.url().split('?').next().is_some_and(|path| {
                    matches!(path, "/" | "/keys") || request_link_id(path).is_some()
                })
            {
                session.flash = None;
            }
            return (id.to_owned(), snapshot, false);
        }
    }
    // Bound the demo's in-memory session store.
    if store.len() >= 2048 {
        if let Some(oldest) = store
            .iter()
            .min_by_key(|(_, s)| s.expires)
            .map(|(id, _)| id.clone())
        {
            store.remove(&oldest);
        }
    }
    let id = token();
    let session = Session {
        csrf: token(),
        security: false,
        flash: None,
        expires: now + Duration::from_secs(8 * 3600),
        principal: None,
        actor_id: None,
        pending: None,
    };
    store.insert(id.clone(), session.clone());
    (id, session, true)
}

struct Reply {
    code: u16,
    body: String,
    media: &'static str,
    location: Option<String>,
    cookie: Option<String>,
}

const JSON: &str = "application/json; charset=utf-8";
const HTML: &str = "text/html; charset=utf-8";

impl Reply {
    fn text(code: u16, body: impl Into<String>) -> Self {
        Self {
            code,
            body: body.into(),
            media: "text/plain; charset=utf-8",
            location: None,
            cookie: None,
        }
    }
    fn content(media: &'static str, body: &str) -> Self {
        Self {
            media,
            ..Self::text(200, body)
        }
    }
    fn redirect(location: impl Into<String>) -> Self {
        Self {
            location: Some(location.into()),
            ..Self::text(303, "See other")
        }
    }
}

fn wants_json(request: &Request) -> bool {
    request
        .headers()
        .iter()
        .any(|header| header.field.equiv("Accept") && header.value.as_str() == "application/json")
}

fn browser_reply(mut reply: Reply, request: &Request, templates: &Environment<'_>) -> Reply {
    let path = request.url().split('?').next().unwrap_or("/");
    let api = path == "/people/search"
        || path
            .strip_suffix("/jira")
            .and_then(request_link_id)
            .is_some();
    let enhanced = wants_json(request);
    if reply.code >= 400 && reply.media != JSON {
        let message = if reply.code >= 500 {
            "The portal could not complete this action. Try again in a moment."
        } else {
            &reply.body
        };
        if enhanced || api {
            reply.body = json!({"error": message}).to_string();
            reply.media = JSON;
        } else {
            reply.body = templates
                .get_template("error.html")
                .and_then(|template| template.render(context! { message }))
                .unwrap_or_else(|_| "<!doctype html><html lang=\"en\"><title>Portal warning</title><dialog open><p>The portal could not complete this action.</p><a href=\"/\">Return to the portal</a></dialog></html>".to_owned());
            reply.media = HTML;
        }
    } else if enhanced && !api {
        let location = reply.location.take().or_else(|| {
            (reply.code == 200 && reply.media == HTML).then(|| request.url().to_owned())
        });
        if let Some(location) = location {
            reply.code = 200;
            reply.body = json!({"location": location}).to_string();
            reply.media = JSON;
        }
    }
    reply
}

fn request_ticket(
    db: &mut postgres::Client,
    request_id: i64,
    session: &Session,
) -> Result<Option<Value>> {
    let actor = session.actor_id.as_deref().unwrap_or("demo:requester");
    let row = db.query_opt(
        "SELECT issue_key, CASE WHEN state = 'uncertain' AND result = 'Delivery was attempted'
             AND retry_at > clock_timestamp() - interval '15 seconds' THEN 'pending' ELSE state END AS state
         FROM jira_requests j WHERE id = $1 AND EXISTS (
             SELECT 1 FROM proposals WHERE jira_request_id = j.id AND ($2 OR requester_actor = $3)
         )", &[&request_id, &session.security, &actor],
    )?;
    Ok(row.map(|row| {
        let key: Option<String> = row.get("issue_key");
        let url = key.as_ref().and_then(|key| {
            crate::jira::browse_origin().map(|origin| format!("{origin}/browse/{key}"))
        });
        json!({"state": row.get::<_, String>("state"), "key": key, "url": url})
    }))
}

fn home(session: &Session, template: &Environment<'_>, request_id: Option<i64>) -> Result<Reply> {
    let mut db = crate::connect()?;
    let actor = session.actor_id.as_deref().unwrap_or("demo:requester");
    let ticket = if let Some(id) = request_id {
        let ticket = request_ticket(&mut db, id, session)?;
        if ticket.is_none() {
            return Ok(Reply::text(404, "Request not found"));
        }
        ticket
    } else {
        None
    };
    let server_rows = db.query(
        "SELECT servers.*, count(grants.user_id) AS grant_count FROM servers
         LEFT JOIN grants ON grants.server_id = servers.id GROUP BY servers.id ORDER BY project, name", &[],
    )?;
    let mut projects: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut servers = Vec::new();
    for server in server_rows {
        let project: String = server.get("project");
        let error = server.get::<_, Option<String>>("last_error").is_some();
        let synced =
            server.get::<_, i32>("desired_revision") == server.get::<_, i32>("applied_revision");
        let entry = json!({
            "project": project, "id": server.get::<_, String>("id"), "name": server.get::<_, String>("name"),
            "last_error": error, "grant_count": server.get::<_, i64>("grant_count"),
            "status": if error { "Retrying" } else if synced { "Verified" } else { "Sync pending" },
        });
        projects.entry(project).or_default().push(entry.clone());
        servers.push(entry);
    }
    let user_count: i64 = db
        .query_one(
            "SELECT count(*) FROM directory_users WHERE disabled_at IS NULL
         AND NOT EXISTS (SELECT 1 FROM okta_disables WHERE user_id = directory_users.id)",
            &[],
        )?
        .get(0);
    let proposals: Vec<_> = db.query(
        "SELECT proposals.*, directory_users.name AS user_name, servers.project, servers.name AS server_name,
            servers.last_error, j.state AS jira_state, j.issue_key,
            to_char(decided_at AT TIME ZONE 'UTC', 'Mon DD, HH24:MI') AS decided
         FROM proposals JOIN servers ON servers.id = proposals.server_id
         JOIN directory_users ON directory_users.id = proposals.user_id
         LEFT JOIN jira_requests j ON j.id = proposals.jira_request_id
         WHERE ($1::bigint IS NULL OR jira_request_id = $1 AND ($2 OR requester_actor = $3))
         ORDER BY (status = 'pending') DESC, proposals.id DESC", &[&request_id, &session.security, &actor],
    )?.iter().map(|row| {
        let status: String = row.get("status");
        let deployment: Option<String> = row.get("deployment_status");
        let has_error = row.get::<_, Option<String>>("last_error").is_some();
        let requester: String = row.get("requester");
        let requester_actor: Option<String> = row.get("requester_actor");
        let own = requester_actor.as_deref().map_or_else(
            || requester == session.principal.as_deref().unwrap_or("Security administrator"),
            |id| id == session.actor_id.as_deref().unwrap_or("demo:security"),
        );
        let (label, tone) = match (status.as_str(), deployment.as_deref(), has_error) {
            ("approved", Some("verified"), _) => ("Verified", ""),
            ("approved", Some("superseded"), _) => ("Superseded", "pending"),
            ("approved", _, true) => ("Approved · retrying", "error"),
            ("approved", _, false) => ("Approved · syncing", "pending"),
            ("rejected", _, _) => ("Rejected", "error"),
            _ => ("Pending", "pending"),
        };
        let show_jira = session.security || requester_actor.as_deref() == Some(actor);
        json!({"status": status, "label": label, "tone": tone, "id": row.get::<_, i64>("id"),
            "reason": row.get::<_, String>("reason"), "operation": row.get::<_, String>("operation"),
            "user_name": row.get::<_, String>("user_name"), "requester": requester, "own": own,
            "server_name": row.get::<_, String>("server_name"), "project": row.get::<_, String>("project"),
            "reviewer": row.get::<_, Option<String>>("reviewer"), "decided": row.get::<_, Option<String>>("decided"),
            "jira_request": show_jira.then(|| row.get::<_, Option<i64>>("jira_request_id")).flatten(),
            "jira_state": show_jira.then(|| row.get::<_, Option<String>>("jira_state")).flatten(),
            "issue_key": show_jira.then(|| row.get::<_, Option<String>>("issue_key")).flatten()})
    }).collect();
    let revocations: Vec<_> = if session.security {
        db.query(
            "SELECT name, to_char(okta_disables.disabled_at AT TIME ZONE 'UTC', 'Mon DD, HH24:MI') AS started,
                to_char((okta_disables.disabled_at + interval '8 hours') AT TIME ZONE 'UTC', 'Mon DD, HH24:MI') AS deadline,
                count(revocation_targets.verified_at) AS verified,
                (SELECT count(*) FROM servers) AS total,
                okta_disables.event_id AS event_id,
                (SELECT source FROM okta_lifecycle_events WHERE issuer = okta_disables.event_issuer
                    AND event_id = okta_disables.event_id) AS event_source,
                string_agg(server_id || ' · ' || to_char(revocation_targets.verified_at AT TIME ZONE 'UTC', 'Mon DD, HH24:MI:SS') || ' UTC',
                    E'\n' ORDER BY server_id) AS evidence,
                coalesce(string_agg(server_id, ', ' ORDER BY server_id) FILTER (WHERE revocation_targets.verified_at IS NULL), '') AS outstanding,
                CASE WHEN processed_at IS NOT NULL AND count(server_id) = count(revocation_targets.verified_at)
                    THEN CASE WHEN max(revocation_targets.verified_at) > okta_disables.disabled_at + interval '8 hours'
                        THEN 'Verified late' ELSE 'Verified' END
                    WHEN clock_timestamp() >= okta_disables.disabled_at + interval '8 hours' THEN 'Overdue'
                    WHEN processed_at IS NULL THEN 'Queued' ELSE 'Removing keys' END AS status
             FROM okta_disables JOIN directory_users ON id = okta_disables.user_id
             LEFT JOIN revocation_targets USING (user_id)
             GROUP BY okta_disables.user_id, name ORDER BY okta_disables.disabled_at DESC", &[],
        )?.iter().map(|row| json!({"name": row.get::<_, String>("name"), "started": row.get::<_, String>("started"),
            "deadline": row.get::<_, String>("deadline"), "verified": row.get::<_, i64>("verified"),
            "total": row.get::<_, i64>("total"), "outstanding": row.get::<_, String>("outstanding"),
            "status": row.get::<_, String>("status"), "event_id": row.get::<_, Option<String>>("event_id"),
            "event_source": row.get::<_, Option<String>>("event_source"),
            "evidence": row.get::<_, Option<String>>("evidence")})).collect()
    } else {
        Vec::new()
    };
    let html = template.get_template("index.html")?.render(context! {
        role => if session.security { "security" } else { "requester" }, csrf => session.csrf,
        flash => session.flash, user_count, servers, projects, proposals, revocations, principal => session.principal,
        request_id, ticket, jira_origin => crate::jira::browse_origin(),
    })?;
    Ok(Reply::content("text/html; charset=utf-8", &html))
}

fn value<'a>(form: &'a Form, field: &str) -> &'a str {
    form.get(field)
        .and_then(|values| values.first())
        .map(String::as_str)
        .unwrap_or("")
}

fn queue_disable(form: &Form, actor: &str) -> Result<(Reply, Option<String>)> {
    let Ok(user) = value(form, "user").parse::<i32>() else {
        return Ok((Reply::text(400, "Select a directory user"), None));
    };
    let mut db = crate::connect()?;
    let mut tx = db.transaction()?;
    if tx
        .query_opt(
            "SELECT id FROM directory_users WHERE id = $1 FOR UPDATE",
            &[&user],
        )?
        .is_none()
    {
        return Ok((Reply::text(400, "Unknown directory user"), None));
    }
    let inserted = tx.execute(
        "INSERT INTO okta_disables (user_id, requested_by) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        &[&user, &actor],
    )?;
    tx.commit()?;
    let message = if inserted == 1 {
        "Okta disable queued for every managed server."
    } else {
        "This Okta disable is already recorded."
    };
    Ok((Reply::redirect("/#revocations"), Some(message.into())))
}

fn propose(form: &Form, actor: &str, actor_id: &str) -> Result<(Reply, Option<String>)> {
    let client = value(form, "client");
    let operation = value(form, "operation");
    let reason = value(form, "reason").trim();
    let servers: Vec<String> = form
        .get("servers")
        .into_iter()
        .flatten()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let users = form
        .get("users")
        .into_iter()
        .flatten()
        .map(|id| id.parse::<i32>())
        .collect::<std::result::Result<BTreeSet<_>, _>>();
    let Ok(users) = users else {
        return Ok((Reply::text(400, "Invalid user selection"), None));
    };
    let users: Vec<_> = users.into_iter().collect();
    if !matches!(operation, "add" | "remove") || !(1..=500).contains(&reason.chars().count()) {
        return Ok((
            Reply::text(
                400,
                "Choose a change and enter a reason of up to 500 characters",
            ),
            None,
        ));
    }
    if !(1..=100).contains(&users.len()) || !(1..=5).contains(&servers.len()) {
        return Ok((
            Reply::text(400, "Select at least one user and one server"),
            None,
        ));
    }
    if client.is_empty() {
        return Ok((Reply::text(400, "Select a client"), None));
    }
    let mut db = crate::connect()?;
    let mut tx = db.transaction()?;
    let rows = tx.query(
        "SELECT id FROM directory_users WHERE id = ANY($1) AND disabled_at IS NULL
        AND NOT EXISTS (SELECT 1 FROM okta_disables WHERE user_id = id) ORDER BY id FOR UPDATE",
        &[&users],
    )?;
    let server_count: i64 = tx
        .query_one(
            "SELECT count(*) FROM servers WHERE id = ANY($1) AND project = $2",
            &[&servers, &client],
        )?
        .get(0);
    if rows.len() != users.len()
        || tx
            .query_opt(
                "SELECT 1 FROM okta_disables WHERE user_id = ANY($1)",
                &[&users],
            )?
            .is_some()
    {
        return Ok((Reply::text(400, "Unknown or disabled user selection"), None));
    }
    if server_count as usize != servers.len() {
        return Ok((
            Reply::text(400, "Select servers that belong to the chosen client"),
            None,
        ));
    }
    let inserted = tx.query(
        "INSERT INTO proposals (user_id, server_id, operation, reason, requester, requester_actor)
         SELECT selected.user_id, target, $1, $2, $6, $7
         FROM unnest($3::integer[]) AS selected(user_id) CROSS JOIN unnest($4::text[]) AS targets(target)
         LEFT JOIN grants ON (grants.user_id, grants.server_id) = (selected.user_id, target)
         WHERE (grants.user_id IS NULL) = $5
         ON CONFLICT (user_id, server_id) WHERE status = 'pending' DO NOTHING RETURNING id",
        &[&operation, &reason, &users, &servers, &(operation == "add"), &actor, &actor_id],
    )?;
    let count = inserted.len();
    let destination = if count > 0 && crate::jira::enabled() {
        let ids: Vec<i64> = inserted.iter().map(|row| row.get("id")).collect();
        let request_id: i64 = tx
            .query_one("INSERT INTO jira_requests DEFAULT VALUES RETURNING id", &[])?
            .get(0);
        tx.execute(
            "UPDATE proposals SET jira_request_id = $1 WHERE id = ANY($2)",
            &[&request_id, &ids],
        )?;
        format!("/request/{request_id}")
    } else {
        "/#requests".to_owned()
    };
    tx.commit()?;
    let skipped = users.len() * servers.len() - count;
    Ok((Reply::redirect(destination), Some(format!("Submitted {count} requests. {skipped} already matched the desired access or were pending."))))
}

fn review(path: &str, actor: &str, actor_id: &str) -> Result<(Reply, Option<String>)> {
    let Some((id, decision)) = path
        .strip_prefix("/proposals/")
        .and_then(|suffix| suffix.split_once('/'))
    else {
        return Ok((Reply::text(404, "Page not found"), None));
    };
    let Ok(id) = id.parse::<i64>() else {
        return Ok((Reply::text(400, "Invalid request ID"), None));
    };
    if !matches!(decision, "approved" | "rejected") {
        return Ok((Reply::text(400, "Invalid decision"), None));
    }
    let mut db = crate::connect()?;
    let mut tx = db.transaction()?;
    let identity = tx.query_opt("SELECT directory_users.id FROM proposals JOIN directory_users ON user_id = directory_users.id
        WHERE proposals.id = $1 FOR UPDATE OF directory_users", &[&id])?;
    if let Some(identity) = identity {
        let user: i32 = identity.get(0);
        if tx
            .query_opt("SELECT 1 FROM okta_disables WHERE user_id = $1", &[&user])?
            .is_some()
        {
            return Ok((Reply::text(409, "Okta disabled this user"), None));
        }
    }
    let row = tx.query_opt("SELECT * FROM proposals WHERE id = $1 FOR UPDATE", &[&id])?;
    let Some(row) = row.filter(|row| row.get::<_, String>("status") == "pending") else {
        return Ok((
            Reply::text(409, "This request was already reviewed or no longer exists"),
            None,
        ));
    };
    let mut revision: Option<i32> = None;
    if decision == "approved" {
        let owner = row.get::<_, Option<String>>("requester_actor");
        if owner.as_deref() == Some(actor_id)
            || (owner.is_none() && row.get::<_, String>("requester") == actor)
        {
            return Ok((
                Reply::text(
                    403,
                    "A different security administrator must approve this request",
                ),
                None,
            ));
        }
        let server: String = row.get("server_id");
        let user: i32 = row.get("user_id");
        revision = Some(tx.query_one(
            "UPDATE servers SET desired_revision = desired_revision + 1, retry_at = now(), last_error = NULL
             WHERE id = $1 RETURNING desired_revision", &[&server],
        )?.get(0));
        if row.get::<_, String>("operation") == "add" {
            tx.execute(
                "INSERT INTO grants VALUES ($1, $2) ON CONFLICT DO NOTHING",
                &[&user, &server],
            )?;
        } else {
            tx.execute(
                "DELETE FROM grants WHERE user_id = $1 AND server_id = $2",
                &[&user, &server],
            )?;
        }
    }
    tx.execute(
        "UPDATE proposals SET status = $1, reviewer = $4, decided_at = now(), revision = $2 WHERE id = $3",
        &[&decision, &revision, &id, &actor],
    )?;
    tx.commit()?;
    Ok((
        Reply::redirect("/#requests"),
        Some(format!("Request #{id} {decision}.")),
    ))
}

fn request_link_id(path: &str) -> Option<i64> {
    let value = path.strip_prefix("/request/")?;
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse::<i64>().ok().filter(|id| *id > 0)
}

fn okta_login(
    path: &str,
    request: &Request,
    id: &str,
    sessions: &Sessions,
    okta: &Okta,
) -> Result<Reply> {
    let mut query = Form::new();
    if let Some((_, raw)) = request.url().split_once('?') {
        for (key, value) in url::form_urlencoded::parse(raw.as_bytes()) {
            query
                .entry(key.into_owned())
                .or_default()
                .push(value.into_owned());
        }
    }
    let destination = query
        .get("next")
        .and_then(|values| match values.as_slice() {
            [next] => {
                let path = format!("/{next}");
                (matches!(path.as_str(), "/keys" | "/audit") || request_link_id(&path).is_some())
                    .then_some(path)
            }
            _ => None,
        })
        .unwrap_or_else(|| "/".to_owned());
    let host = request
        .headers()
        .iter()
        .find(|header| header.field.equiv("Host"));
    if !host.is_some_and(|header| okta.matches_host(header.value.as_str())) {
        return Ok(Reply::redirect(okta.login_url(
            (path == "/login" && destination != "/").then(|| &destination[1..]),
        )));
    }
    if path == "/login" {
        let (target, pending) = okta.begin()?;
        if let Some(session) = sessions.lock().unwrap().get_mut(id) {
            session.pending = Some((pending, destination));
        }
        return Ok(Reply::redirect(target));
    }
    let state = query
        .get("state")
        .filter(|state| state.len() == 1)
        .map(|state| state[0].as_str());
    let pending = sessions.lock().unwrap().get_mut(id).and_then(|session| {
        if session
            .pending
            .as_ref()
            .is_some_and(|(pending, _)| state.is_some_and(|state| pending.matches(state)))
        {
            session.pending.take()
        } else {
            None
        }
    });
    let Some((pending, destination)) = pending else {
        return Ok(Reply::text(
            400,
            "Invalid or expired sign-in. Return to the portal and try again.",
        ));
    };
    let code = value(&query, "code");
    if query.contains_key("error") || code.is_empty() || query["code"].len() != 1 {
        return Ok(Reply::text(
            403,
            "Okta did not authorize this sign-in. Return to the portal and try again.",
        ));
    }
    let identity = match okta.complete(code.to_owned(), pending) {
        Ok(Some(identity)) => identity,
        Ok(None) => {
            return Ok(Reply::text(
                403,
                "Your Okta account has no SFTP portal role.",
            ))
        }
        Err(error) => {
            eprintln!("Okta sign-in failed: {error}");
            return Ok(Reply::text(
                502,
                "Okta sign-in could not be verified. Return to the portal and try again.",
            ));
        }
    };
    let new_id = token();
    let mut store = sessions.lock().unwrap();
    store.remove(id);
    let actor_id = format!("okta:{}", identity.subject);
    let principal = if identity.label == identity.subject {
        identity.subject
    } else {
        format!("{} ({})", identity.label, identity.subject)
    };
    store.insert(
        new_id.clone(),
        Session {
            csrf: token(),
            security: identity.security,
            flash: None,
            expires: identity.expires,
            principal: Some(principal),
            actor_id: Some(actor_id),
            pending: None,
        },
    );
    Ok(Reply {
        cookie: Some(new_id),
        ..Reply::redirect(&destination)
    })
}

fn manage_access(url: &str, session: &Session, templates: &Environment<'_>) -> Result<Reply> {
    let query = url
        .split_once('?')
        .map(|(_, query)| query)
        .unwrap_or_default();
    let fields: HashMap<_, _> = url::form_urlencoded::parse(query.as_bytes()).collect();
    let server = fields
        .get("server")
        .map(|value| value.as_ref())
        .unwrap_or_default();
    let search = fields
        .get("user")
        .map(|value| value.trim())
        .unwrap_or_default();
    if server.len() > 63 || search.len() > 120 {
        return Ok(Reply::text(400, "Filter is too long"));
    }
    let (choices, servers) = crate::inventory::view(server, search)?;
    if servers.is_empty() && !server.is_empty() {
        return Ok(Reply::text(404, "Unknown server"));
    }
    let html = templates.get_template("keys.html")?.render(context! {
        choices, servers, selected => server, search, csrf => session.csrf, flash => session.flash,
    })?;
    Ok(Reply::content("text/html; charset=utf-8", &html))
}

fn audit_page(url: &str, templates: &Environment<'_>) -> Result<Reply> {
    let query = url.split_once('?').map(|(_, raw)| raw).unwrap_or_default();
    let fields: HashMap<_, _> = url::form_urlencoded::parse(query.as_bytes()).collect();
    let names = ["server", "user", "requester", "approver"];
    let filters = names.map(|name| fields.get(name).map(|value| value.trim()).unwrap_or(""));
    let page = fields
        .get("page")
        .map_or(Ok(1), |value| value.parse::<i64>());
    let Ok(page) = page else {
        return Ok(Reply::text(400, "Invalid audit page"));
    };
    if !(1..=crate::audit::MAX_PAGE).contains(&page)
        || filters.iter().any(|value| value.chars().count() > 120)
    {
        return Ok(Reply::text(400, "Invalid audit filters or page"));
    }
    let (entries, has_next) = crate::audit::search(filters, page)?;
    let page_url = |number: i64| {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        for (name, value) in names.into_iter().zip(filters) {
            if !value.is_empty() {
                query.append_pair(name, value);
            }
        }
        query.append_pair("page", &number.to_string());
        format!("/audit?{}", query.finish())
    };
    let html = templates.get_template("audit.html")?.render(context! {
        entries, page, filters => names.into_iter().zip(filters).collect::<BTreeMap<_, _>>(),
        previous => (page > 1).then(|| page_url(page - 1)),
        next => has_next.then(|| page_url(page + 1)),
    })?;
    Ok(Reply::content("text/html; charset=utf-8", &html))
}

fn search_people(url: &str, session: &Session) -> Result<Reply> {
    let query = url.split_once('?').map(|(_, raw)| raw).unwrap_or_default();
    let fields: HashMap<_, _> = url::form_urlencoded::parse(query.as_bytes()).collect();
    let term = fields
        .get("q")
        .map(|value| value.trim())
        .unwrap_or_default();
    let mode = fields
        .get("mode")
        .map(|value| value.as_ref())
        .unwrap_or("request");
    if !matches!(mode, "request" | "registered" | "offboarding") || term.chars().count() > 120 {
        return Ok(Reply::text(400, "Invalid directory search"));
    }
    if mode != "request" && !session.security {
        return Ok(Reply::text(
            403,
            "This directory search requires the Security role",
        ));
    }
    let rows = if term.chars().count() < 2 {
        Vec::new()
    } else {
        crate::connect()?.query(
            "WITH matches AS (
                SELECT id, name, email, CASE WHEN lower(email) = lower($1) THEN 0
                    WHEN strpos(lower(name), lower($1)) = 1 THEN 1
                    WHEN strpos(lower(email), lower($1)) = 1 THEN 2 ELSE 3 END AS rank
                FROM directory_users AS u
                WHERE u.disabled_at IS NULL
                  AND NOT EXISTS (SELECT 1 FROM okta_disables WHERE user_id = u.id)
                  AND (NOT $2 OR EXISTS (SELECT 1 FROM public_keys WHERE user_id = u.id))
                  AND (strpos(lower(name), lower($1)) > 0 OR strpos(lower(email), lower($1)) > 0)
                ORDER BY rank, lower(name), lower(email), id
                LIMIT 21
            ) SELECT id, name, email,
                CASE WHEN $3 THEN (SELECT string_agg(server_id, ', ' ORDER BY server_id) FROM grants WHERE user_id = matches.id) END AS access
              FROM matches
              ORDER BY rank, lower(name), lower(email), id",
            &[&term, &(mode == "registered"), &(mode == "request")],
        )?
    };
    let more = rows.len() > 20;
    let people: Vec<_> = rows.iter().take(20).map(|row| json!({
        "id": row.get::<_, i32>("id"), "name": row.get::<_, String>("name"),
        "email": row.get::<_, String>("email"), "access": row.get::<_, Option<String>>("access"),
    })).collect();
    Ok(Reply::content(
        "application/json; charset=utf-8",
        &json!({"people": people, "more": more}).to_string(),
    ))
}

fn route(
    request: &mut Request,
    id: &str,
    session: &Session,
    sessions: &Sessions,
    templates: &Environment<'_>,
    okta: Option<&Okta>,
) -> Result<Reply> {
    let path = request.url().split('?').next().unwrap_or("/").to_owned();
    let request_id = request_link_id(&path);
    let ticket_id = path.strip_suffix("/jira").and_then(request_link_id);
    let page_name = match path.as_str() {
        "/keys" => Some("Manage Access"),
        "/audit" => Some("Audit Log"),
        _ if request_id.is_some() => Some("Access Request"),
        _ => None,
    };
    if request.method() == &Method::Get {
        if let Some(ticket_id) = ticket_id {
            if okta.is_some() && session.principal.is_none() {
                return Ok(Reply::text(401, "Sign in with Okta first"));
            }
            return Ok(
                match request_ticket(&mut crate::connect()?, ticket_id, session)? {
                    Some(ticket) => {
                        Reply::content("application/json; charset=utf-8", &ticket.to_string())
                    }
                    None => Reply::text(404, "Request not found"),
                },
            );
        }
        if let Some(okta) = okta {
            if matches!(path.as_str(), "/login" | "/oidc/callback") {
                return okta_login(&path, request, id, sessions, okta);
            }
            if (path == "/" || page_name.is_some()) && session.principal.is_none() {
                if wants_json(request) {
                    return Ok(Reply::text(
                        401,
                        "Your portal session ended. Sign in again before trying this action.",
                    ));
                }
                let html = templates.get_template("login.html")?.render(
                    context! { login => okta.login_url(page_name.map(|_| &path[1..])), page_name },
                )?;
                return Ok(Reply::content("text/html; charset=utf-8", &html));
            }
        }
        return match path.as_str() {
            "/" => home(session, templates, None),
            _ if request_id.is_some() => home(session, templates, request_id),
            "/people/search" if okta.is_some() && session.principal.is_none() => {
                Ok(Reply::text(401, "Sign in with Okta first"))
            }
            "/people/search" => search_people(request.url(), session),
            "/keys" if session.security => manage_access(request.url(), session, templates),
            "/audit" if session.security => audit_page(request.url(), templates),
            "/keys" | "/audit" => Ok(Reply::text(
                403,
                format!("{} requires the Security role", page_name.unwrap()),
            )),
            "/static/portal.css" => Ok(Reply::content(
                "text/css; charset=utf-8",
                include_str!("../static/portal.css"),
            )),
            "/static/portal.js" => Ok(Reply::content(
                "text/javascript; charset=utf-8",
                include_str!("../static/portal.js"),
            )),
            _ => Ok(Reply::text(404, "Page not found")),
        };
    }
    if request.method() != &Method::Post || path == "/audit" {
        return Ok(Reply::text(405, "Method not allowed"));
    }
    if okta.is_some() && session.principal.is_none() {
        return Ok(Reply::text(
            401,
            "Your portal session ended. Sign in again before trying this action.",
        ));
    }
    let mut bytes = Vec::new();
    request.as_reader().take(32769).read_to_end(&mut bytes)?;
    if bytes.len() > 32768 {
        return Ok(Reply::text(413, "Form is too large"));
    }
    let mut form: Form = HashMap::new();
    for (field, value) in url::form_urlencoded::parse(&bytes) {
        form.entry(field.into_owned())
            .or_default()
            .push(value.into_owned());
    }
    if value(&form, "csrf") != session.csrf {
        return Ok(Reply::text(400, "Invalid form token"));
    }
    let actor = session.principal.as_deref().unwrap_or(if session.security {
        "Security administrator"
    } else {
        "Project operator"
    });
    let actor_id = session.actor_id.as_deref().unwrap_or(if session.security {
        "demo:security"
    } else {
        "demo:requester"
    });
    let (reply, flash) = match path.as_str() {
        "/logout" if okta.is_some() => {
            sessions.lock().unwrap().remove(id);
            return Ok(Reply {
                cookie: Some(String::new()),
                ..Reply::redirect("/")
            });
        }
        "/role" if okta.is_some() => return Ok(Reply::text(403, "Your role is managed by Okta")),
        "/role" => {
            let role = value(&form, "role");
            if !matches!(role, "requester" | "security") {
                return Ok(Reply::text(400, "Invalid role"));
            }
            if let Some(stored) = sessions.lock().unwrap().get_mut(id) {
                stored.security = role == "security";
            }
            return Ok(Reply::redirect("/"));
        }
        "/proposals" if !session.security => propose(&form, actor, actor_id)?,
        "/keys/proposals" if session.security => {
            let (mut reply, flash) = propose(&form, actor, actor_id)?;
            if reply.location.as_deref() == Some("/#requests") {
                reply.location = Some("/keys".into());
            }
            (reply, flash)
        }
        "/keys/refresh" if session.security => {
            if !crate::inventory::request_scan(value(&form, "server"))? {
                return Ok(Reply::text(404, "Unknown server"));
            }
            (
                Reply::redirect("/keys"),
                Some("Server read queued. Reload this page to see the result.".into()),
            )
        }
        "/keys/proposals" | "/keys/refresh" => (
            Reply::text(403, "Manage Access is available to security administrators"),
            None,
        ),
        "/okta/disable" if session.security && okta.is_none() => queue_disable(&form, actor)?,
        "/okta/disable" => (
            Reply::text(
                403,
                "Okta disable simulation is available only to the demo security role",
            ),
            None,
        ),
        path if path.starts_with("/proposals/") && session.security => {
            review(path, actor, actor_id)?
        }
        path if path.starts_with("/proposals") => (
            Reply::text(403, "Your role cannot perform that action"),
            None,
        ),
        _ => (Reply::text(404, "Page not found"), None),
    };
    if let Some(stored) = sessions.lock().unwrap().get_mut(id) {
        stored.flash = flash;
    }
    Ok(reply)
}

pub fn serve() -> Result<()> {
    let okta = Okta::from_env()?;
    let mut templates = Environment::new();
    templates.set_auto_escape_callback(|_| AutoEscape::Html);
    templates.add_template("index.html", include_str!("../templates/index.html"))?;
    templates.add_template("login.html", include_str!("../templates/login.html"))?;
    templates.add_template("error.html", include_str!("../templates/error.html"))?;
    templates.add_template("warning.html", include_str!("../templates/warning.html"))?;
    templates.add_template("keys.html", include_str!("../templates/keys.html"))?;
    templates.add_template("audit.html", include_str!("../templates/audit.html"))?;
    templates.add_template(
        "people_picker.html",
        include_str!("../templates/people_picker.html"),
    )?;
    let templates = Arc::new(templates);
    let sessions = Arc::new(Sessions::default());
    let server = Arc::new(Server::http("0.0.0.0:8080").map_err(|error| anyhow!("{error}"))?);
    eprintln!("Access portal listening on port 8080");
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for mut request in server.incoming_requests() {
                    let (id, session, new_session) = open_session(&request, &sessions);
                    let reply = route(&mut request, &id, &session, &sessions, &templates, okta.as_ref())
                        .unwrap_or_else(|error| {
                            eprintln!("Portal request failed: {error:#}");
                            Reply::text(500, "Portal request failed. Check the web container logs.")
                        });
                    let reply = browser_reply(reply, &request, &templates);
                    let mut response = Response::from_string(reply.body)
                        .with_status_code(reply.code)
                        .with_header(Header::from_bytes("Content-Type", reply.media).unwrap())
                        .with_header(Header::from_bytes("Cache-Control", "no-store").unwrap())
                        .with_header(Header::from_bytes("Vary", "Accept").unwrap())
                        .with_header(Header::from_bytes("Referrer-Policy", "no-referrer").unwrap());
                    let cookie = reply.cookie.or_else(|| {
                        (new_session && !request.url().starts_with("/static/")).then_some(id)
                    });
                    if let Some(cookie) = cookie {
                        let policy = if okta.is_some() { "Lax" } else { "Strict" };
                        let secure = if okta.as_ref().is_some_and(Okta::cookie_is_secure) { "; Secure" } else { "" };
                        let expires = if cookie.is_empty() { "; Max-Age=0" } else { "" };
                        response.add_header(Header::from_bytes("Set-Cookie", format!("portal={cookie}; Path=/; HttpOnly; SameSite={policy}{secure}{expires}")).unwrap());
                    }
                    if let Some(location) = reply.location {
                        response.add_header(Header::from_bytes("Location", location).unwrap());
                    }
                    let _ = request.respond(response);
                }
            });
        }
    });
    Ok(())
}
