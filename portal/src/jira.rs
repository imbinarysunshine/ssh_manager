use anyhow::{bail, Context, Result};
use openidconnect::reqwest::{self, blocking::Client, StatusCode};
use serde_json::{json, Value};
use std::{env, fs, io::Read, thread, time::Duration};
use url::Url;

pub fn enabled() -> bool {
    env::var("JIRA_ENABLED").as_deref() == Ok("1")
}

fn origin(name: &str) -> Result<Url> {
    let url = Url::parse(&env::var(name)?).with_context(|| format!("Invalid {name}"))?;
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if url.host().is_none()
        || !(url.scheme() == "https" || url.scheme() == "http" && loopback)
        || url.path() != "/"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("{name} must be an HTTPS origin or an HTTP loopback origin");
    }
    Ok(url)
}

pub fn browse_origin() -> Option<String> {
    origin("JIRA_ORIGIN")
        .ok()
        .map(|url| url.origin().ascii_serialization())
}

struct Jira {
    http: Client,
    endpoint: Url,
    portal: Url,
    email: String,
    token: String,
    destination: Destination,
}

enum Destination {
    Project { key: String, issue_type: String },
    ServiceDesk { id: String, request_type: String },
}

fn numeric_env(name: &str) -> Result<String> {
    let value = env::var(name).unwrap_or_default();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("{name} must be a numeric ID");
    }
    Ok(value)
}

impl Jira {
    fn load() -> Result<Self> {
        let contents = fs::read_to_string(env::var("JIRA_TOKEN_FILE")?)
            .context("Could not read Jira token file")?;
        let token = crate::oidc::read_secret(&contents, "JIRA_API_TOKEN")
            .context("Invalid Jira token file")?
            .to_owned();
        let email = env::var("JIRA_EMAIL")?;
        if token.is_empty() || email.trim().is_empty() {
            bail!("Jira email and token are required");
        }
        let (destination, endpoint) = if ["JIRA_SERVICE_DESK_ID", "JIRA_REQUEST_TYPE_ID"]
            .into_iter()
            .any(|name| env::var(name).is_ok_and(|value| !value.is_empty()))
        {
            (
                Destination::ServiceDesk {
                    id: numeric_env("JIRA_SERVICE_DESK_ID")?,
                    request_type: numeric_env("JIRA_REQUEST_TYPE_ID")?,
                },
                "/rest/servicedeskapi/request",
            )
        } else {
            let key = env::var("JIRA_PROJECT_KEY").unwrap_or_default();
            if key.trim().is_empty() {
                bail!("Set JIRA_PROJECT_KEY or the Jira Service Management IDs");
            }
            (
                Destination::Project {
                    key,
                    issue_type: numeric_env("JIRA_ISSUE_TYPE_ID")?,
                },
                "/rest/api/3/issue",
            )
        };
        Ok(Self {
            http: Client::builder()
                .timeout(Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            endpoint: origin("JIRA_ORIGIN")?.join(endpoint)?,
            portal: origin("JIRA_PORTAL_ORIGIN")?,
            email,
            token,
            destination,
        })
    }

    fn send_next(&self) -> Result<bool> {
        let mut db = crate::connect()?;
        let mut tx = db.transaction()?;
        let Some(job) = tx.query_opt(
            "SELECT id, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS submitted
             FROM jira_requests WHERE state = 'pending' AND retry_at <= clock_timestamp()
             ORDER BY retry_at, id LIMIT 1 FOR UPDATE SKIP LOCKED", &[],
        )? else {
            return Ok(false);
        };
        let id: i64 = job.get("id");
        let rows = tx.query(
            "SELECT p.id, p.operation, p.reason, p.requester, s.id AS server_id,
                    s.project, s.name AS server_name, u.name, u.email
             FROM proposals p JOIN servers s ON s.id = p.server_id
             JOIN directory_users u ON u.id = p.user_id
             WHERE p.jira_request_id = $1 ORDER BY s.id, u.name, p.id",
            &[&id],
        )?;
        let Some(first) = rows.first() else {
            tx.execute("UPDATE jira_requests SET state = 'failed', result = 'No access changes' WHERE id = $1", &[&id])?;
            tx.commit()?;
            return Ok(true);
        };
        let operation = if first.get::<_, &str>("operation") == "add" {
            "Add"
        } else {
            "Remove"
        };
        let client: &str = first.get("project");
        let link = self.portal.join(&format!("/request/{id}"))?;
        let mut content = vec![
            json!({"type":"paragraph","content":[{"type":"text","text":"Open the access request in the portal",
                "marks":[{"type":"link","attrs":{"href": link.as_str()}}]}]}),
            paragraph(format!("Change: {operation} SFTP access")),
            paragraph(format!("Client: {client}")),
            paragraph(format!("Requester: {}", first.get::<_, &str>("requester"))),
            paragraph(format!(
                "Submitted: {} UTC",
                job.get::<_, &str>("submitted")
            )),
            paragraph(format!("Reason: {}", first.get::<_, &str>("reason"))),
        ];
        let changes: Vec<_> = rows.iter().map(|row| json!({"type":"listItem","content":[paragraph(format!(
            "#{} · {} ({}) · {} ({})", row.get::<_, i64>("id"), row.get::<_, &str>("name"),
            row.get::<_, &str>("email"), row.get::<_, &str>("server_name"), row.get::<_, &str>("server_id"),
        ))]})).collect();
        content.push(json!({"type":"bulletList","content":changes}));
        let summary: String = format!("{operation} SFTP access · {client} · request {id}")
            .chars()
            .take(255)
            .collect();
        let description = json!({"type":"doc","version":1,"content":content});
        let (payload, response_key) = match &self.destination {
            Destination::Project { key, issue_type } => (
                json!({"fields":{
                    "project":{"key":key}, "issuetype":{"id":issue_type}, "summary":summary,
                    "description":description,
                }}),
                "key",
            ),
            Destination::ServiceDesk { id, request_type } => (
                json!({
                    "serviceDeskId":id, "requestTypeId":request_type, "isAdfRequest":true,
                    "requestFieldValues":{"summary":summary,"description":description},
                }),
                "issueKey",
            ),
        };
        // Jira's create endpoint can commit even if the connection breaks before we receive a response.
        tx.execute(
            "UPDATE jira_requests SET state = 'uncertain', result = 'Delivery was attempted',
            retry_at = clock_timestamp() WHERE id = $1",
            &[&id],
        )?;
        tx.commit()?;
        let (state, key, result, retry_seconds) = match self
            .http
            .post(self.endpoint.clone())
            .basic_auth(&self.email, Some(&self.token))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .body(payload.to_string())
            .send()
        {
            Ok(response) if response.status() == StatusCode::CREATED => {
                let payload = serde_json::from_reader::<_, Value>(response.take(1_048_576)).ok();
                match payload
                    .as_ref()
                    .and_then(|value| value[response_key].as_str())
                    .filter(|key| valid_key(key))
                {
                    Some(key) => ("sent", Some(key.to_owned()), None, 0),
                    None => (
                        "uncertain",
                        None,
                        Some("Jira returned an invalid issue key".to_owned()),
                        0,
                    ),
                }
            }
            Ok(response) if response.status() == StatusCode::TOO_MANY_REQUESTS => {
                let delay = response
                    .headers()
                    .get("Retry-After")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.parse::<i32>().ok())
                    .unwrap_or(60)
                    .max(1);
                (
                    "pending",
                    None,
                    Some("Jira rate limited the request".to_owned()),
                    delay,
                )
            }
            Ok(response) => {
                let status = response.status();
                let state = if status.is_client_error() && status != StatusCode::REQUEST_TIMEOUT {
                    "failed"
                } else {
                    "uncertain"
                };
                (
                    state,
                    None,
                    Some(format!("Jira returned HTTP {}", status.as_u16())),
                    0,
                )
            }
            Err(_) => (
                "uncertain",
                None,
                Some("No Jira response received".to_owned()),
                0,
            ),
        };
        db.execute(
            "UPDATE jira_requests SET state = $2, issue_key = $3, result = $4,
             retry_at = clock_timestamp() + $5::integer * interval '1 second' WHERE id = $1",
            &[&id, &state, &key, &result, &retry_seconds],
        )?;
        if matches!(state, "failed" | "uncertain") {
            eprintln!(
                "Jira request {id} needs review: {}",
                result.unwrap_or_default()
            );
        }
        Ok(true)
    }
}

fn paragraph(text: String) -> Value {
    let mut content = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if index > 0 {
            content.push(json!({"type":"hardBreak"}));
        }
        if !line.is_empty() {
            content.push(json!({"type":"text","text":line}));
        }
    }
    json!({"type":"paragraph","content":content})
}

fn valid_key(key: &str) -> bool {
    key.len() <= 64
        && key.split_once('-').is_some_and(|(project, number)| {
            !project.is_empty()
                && project
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
                && !number.is_empty()
                && number.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub fn run() -> Result<()> {
    let jira = Jira::load()?;
    loop {
        match jira.send_next() {
            Ok(true) => continue,
            Ok(false) => (),
            Err(error) => eprintln!("Jira queue processing failed: {error:#}"),
        }
        thread::sleep(Duration::from_secs(2));
    }
}
