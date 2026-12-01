use anyhow::{bail, Context, Result};
use openidconnect::reqwest::{self, header};
use postgres::Transaction;
use serde_json::Value;
use std::{env, fs, thread, time::Duration};
use url::Url;

fn issuer() -> Result<Url> {
    let url =
        Url::parse(&env::var("OKTA_ISSUER").context("Set OKTA_ISSUER to your Okta org URL")?)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        bail!("OKTA_ISSUER must be an HTTPS org origin");
    }
    Ok(url)
}

fn issuer_id(issuer: &Url) -> String {
    issuer.origin().ascii_serialization()
}

pub fn link(user: i32, subject: &str) -> Result<()> {
    if !subject.starts_with("00u") || !subject.bytes().all(|c| c.is_ascii_alphanumeric()) {
        bail!("Enter the immutable Okta user ID (00u…), not the username or email");
    }
    let issuer = issuer_id(&issuer()?);
    let mut db = crate::connect()?;
    let inserted = db.execute(
        "INSERT INTO okta_identity_links (issuer, subject, user_id) VALUES ($1, $2, $3)
         ON CONFLICT DO NOTHING",
        &[&issuer, &subject, &user],
    )?;
    if inserted == 0 && db.query_opt(
        "SELECT 1 FROM okta_identity_links WHERE issuer = $1 AND subject = $2 AND user_id = $3",
        &[&issuer, &subject, &user],
    )?.is_none() {
        bail!("The Okta subject or portal user is already linked to another account");
    }
    println!("Okta identity linked to portal user {user}");
    Ok(())
}

fn events(tx: &mut Transaction<'_>, issuer: &str, page: &[Value], source: &str) -> Result<()> {
    for event in page {
        let Some(kind @ ("user.lifecycle.deactivate" | "user.lifecycle.suspend")) =
            event["eventType"].as_str()
        else {
            continue;
        };
        if event["outcome"]["result"].as_str() != Some("SUCCESS") {
            continue;
        }
        let id = event["uuid"].as_str().context("Okta event has no UUID")?;
        let published = event["published"]
            .as_str()
            .context("Okta event has no published timestamp")?;
        let mut targets = event["target"]
            .as_array()
            .context("Okta event has no target list")?
            .iter()
            .filter(|target| target["type"].as_str() == Some("User"));
        let subject = targets
            .next()
            .and_then(|target| target["id"].as_str())
            .context("Okta event has no target user ID")?;
        if targets.next().is_some() {
            bail!("Okta lifecycle event has multiple user targets");
        }
        // Use the same directory row lock as approval and disable processing.
        let user: Option<i32> = tx.query_opt(
            "SELECT directory_users.id FROM okta_identity_links JOIN directory_users ON directory_users.id = user_id
             WHERE issuer = $1 AND subject = $2 FOR UPDATE OF directory_users", &[&issuer, &subject],
        )?.map(|row| row.get(0));
        let inserted = tx.execute(
            "INSERT INTO okta_lifecycle_events (issuer, event_id, event_type, subject, published_at, user_id, source)
             VALUES ($1, $2, $3, $4, $5::text::timestamptz, $6, $7) ON CONFLICT DO NOTHING",
            &[&issuer, &id, &kind, &subject, &published, &user, &source],
        )?;
        if let (1, Some(user)) = (inserted, user) {
            tx.execute(
                "INSERT INTO okta_disables (user_id, disabled_at, event_issuer, event_id)
                 VALUES ($1, $2::text::timestamptz, $3, $4) ON CONFLICT DO NOTHING",
                &[&user, &published, &issuer, &id],
            )?;
        }
    }
    Ok(())
}

pub fn replay(file: &str) -> Result<()> {
    let issuer = issuer_id(&issuer()?);
    let page: Vec<Value> = serde_json::from_slice(&fs::read(file)?)?;
    let mut db = crate::connect()?;
    let mut tx = db.transaction()?;
    events(&mut tx, &issuer, &page, "fixture")?;
    tx.commit()?;
    println!("Okta fixture ingested");
    Ok(())
}

fn validate_cursor(endpoint: &Url, url: &Url) -> Result<()> {
    if url.origin() != endpoint.origin()
        || url.path() != endpoint.path()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        bail!("Invalid Okta System Log pagination URL");
    }
    Ok(())
}

fn poll_page(
    http: &reqwest::blocking::Client,
    endpoint: &Url,
    issuer: &str,
    credential: &header::HeaderValue,
) -> Result<bool> {
    let mut db = crate::connect()?;
    let mut tx = db.transaction()?;
    let since = tx.query_one(
        "SELECT to_char((clock_timestamp() - interval '5 minutes') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')",
        &[],
    )?;
    let since: String = since.get(0);
    let mut initial = endpoint.clone();
    initial
        .query_pairs_mut()
        .append_pair("since", &since)
        .append_pair("sortOrder", "ASCENDING")
        .append_pair(
            "filter",
            "eventType eq \"user.lifecycle.deactivate\" or eventType eq \"user.lifecycle.suspend\"",
        );
    tx.execute(
        "INSERT INTO okta_log_cursors (issuer, next_url) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        &[&issuer, &initial.as_str()],
    )?;
    // Commit the start time even if Okta is unreachable during the first fetch.
    tx.commit()?;
    let current: String = db
        .query_one(
            "SELECT next_url FROM okta_log_cursors WHERE issuer = $1",
            &[&issuer],
        )?
        .get(0);
    let current_url = Url::parse(&current)?;
    validate_cursor(endpoint, &current_url)?;
    let response = http
        .get(current_url)
        .header(header::AUTHORIZATION, credential.clone())
        .send()
        .map_err(|_| anyhow::anyhow!("Could not reach the Okta System Log"))?;
    if !response.status().is_success() {
        bail!("Okta System Log returned HTTP {}", response.status());
    }
    let next = response
        .headers()
        .get_all(header::LINK)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .find_map(|link| {
            let (url, rel) = link.trim().split_once('>')?;
            rel.split(';')
                .any(|attribute| attribute.trim() == "rel=\"next\"")
                .then(|| url.strip_prefix('<'))
                .flatten()
        })
        .context("Okta polling response has no next cursor")?;
    let next = Url::parse(next)?;
    validate_cursor(endpoint, &next)?;
    let page: Vec<Value> =
        serde_json::from_reader(response).context("Could not read the Okta System Log response")?;
    let mut tx = db.transaction()?;
    let advanced = tx.execute(
        "UPDATE okta_log_cursors SET next_url = $1, last_success_at = clock_timestamp()
         WHERE issuer = $2 AND next_url = $3",
        &[&next.as_str(), &issuer, &current],
    )?;
    if advanced == 1 {
        events(&mut tx, issuer, &page, "system_log")?;
    }
    tx.commit()?;
    Ok(advanced == 1 && !page.is_empty() && next.as_str() != current)
}

pub fn poll() -> Result<()> {
    let org = issuer()?;
    let issuer = issuer_id(&org);
    let endpoint = org.join("/api/v1/logs")?;
    let file = env::var("OKTA_LOG_CREDENTIAL_FILE").context("Set OKTA_LOG_CREDENTIAL_FILE")?;
    let scheme = env::var("OKTA_LOG_AUTH_SCHEME").unwrap_or_else(|_| "Bearer".into());
    if !matches!(scheme.as_str(), "Bearer" | "SSWS") {
        bail!("OKTA_LOG_AUTH_SCHEME must be Bearer or SSWS");
    }
    let http = reqwest::blocking::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(35))
        .build()?;
    loop {
        let attempt = (|| -> Result<bool> {
            let token = fs::read_to_string(&file)
                .context("Could not read the System Log credential file")?;
            let token = crate::oidc::read_secret(&token, "OKTA_SECURITY_LOG_TOKEN")?;
            let mut credential = header::HeaderValue::from_str(&format!("{scheme} {token}"))?;
            credential.set_sensitive(true);
            poll_page(&http, &endpoint, &issuer, &credential)
        })();
        match attempt {
            Ok(true) => continue,
            Ok(false) => (),
            Err(error) => eprintln!("Okta System Log polling failed: {error}"),
        }
        thread::sleep(Duration::from_secs(15));
    }
}
