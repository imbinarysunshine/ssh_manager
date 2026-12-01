use anyhow::{bail, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    process::{Command, Stdio},
};

const ACCOUNTS: [&str; 2] = ["project_east", "project_west"];

fn fingerprints(server: &str, account: &str) -> Result<BTreeSet<String>> {
    let known_hosts = format!("UserKnownHostsFile=/public/known_hosts.{server}");
    let file = format!("/etc/ssh/authorized_keys/{account}");
    let read = format!("if [ -e {file} ]; then test -f {file} && test -r {file} && {{ test ! -s {file} || ssh-keygen -E sha256 -lf {file}; }}; fi");
    let result = Command::new("timeout")
        .args([
            "--kill-after=2s",
            "12s",
            "ssh",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            &known_hosts,
            "-i",
            "/keys/admin",
            "-l",
            "root",
            "--",
            server,
            &read,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    if !result.status.success() {
        bail!("SSH key file could not be inspected");
    }
    let lines = std::str::from_utf8(&result.stdout)?;
    lines
        .lines()
        .map(|line| {
            let mut fields = line.split_ascii_whitespace();
            fields
                .next()
                .and_then(|bits| bits.parse::<u32>().ok())
                .context("Invalid SSH key size")?;
            let value = fields.next().context("Missing SSH fingerprint")?;
            let hash = value
                .strip_prefix("SHA256:")
                .context("Unexpected SSH fingerprint format")?;
            if STANDARD_NO_PAD.decode(hash)?.len() != 32 {
                bail!("Unexpected SSH fingerprint size");
            }
            Ok(value.to_owned())
        })
        .collect()
}

pub fn scan_next() -> Result<bool> {
    let mut db = crate::connect()?;
    let mut tx = db.transaction()?;
    let Some(server) = tx.query_opt(
        "SELECT id, key_scan_checked_at IS NOT NULL AS has_baseline FROM servers WHERE key_scan_requested OR key_scan_attempted_at IS NULL
         OR key_scan_attempted_at < now() - interval '5 minutes'
         ORDER BY key_scan_requested DESC, key_scan_attempted_at NULLS FIRST, id
         LIMIT 1 FOR UPDATE SKIP LOCKED",
        &[],
    )?
    else {
        return Ok(false);
    };
    let has_baseline: bool = server.get("has_baseline");
    let server: String = server.get("id");
    if server.is_empty()
        || server.len() > 63
        || !server
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    {
        bail!("Invalid managed server hostname");
    }
    let observed = ACCOUNTS
        .iter()
        .map(|account| Ok((*account, fingerprints(&server, account)?)))
        .collect::<Result<Vec<_>>>();
    match observed {
        Ok(observed) => {
            if has_baseline {
                record_changes(&mut tx, &server, &observed)?;
            }
            tx.execute(
                "DELETE FROM installed_server_keys WHERE server_id = $1",
                &[&server],
            )?;
            for (account, keys) in observed {
                let keys: Vec<_> = keys.into_iter().collect();
                tx.execute(
                    "INSERT INTO installed_server_keys (server_id, account, fingerprint)
                    SELECT $1, $2, unnest($3::text[])",
                    &[&server, &account, &keys],
                )?;
            }
            tx.execute("UPDATE servers SET key_scan_checked_at = clock_timestamp(), key_scan_failed = false,
                key_scan_attempted_at = clock_timestamp(), key_scan_requested = false WHERE id = $1", &[&server])?;
        }
        Err(error) => {
            eprintln!("Key inventory read failed for {server}: {error}");
            tx.execute("UPDATE servers SET key_scan_failed = true, key_scan_attempted_at = clock_timestamp(),
                key_scan_requested = false WHERE id = $1", &[&server])?;
        }
    }
    tx.commit()?;
    Ok(true)
}

pub fn request_scan(server: &str) -> Result<bool> {
    Ok(crate::connect()?.execute(
        "UPDATE servers SET key_scan_requested = true WHERE id = $1",
        &[&server],
    )? == 1)
}

fn registry_fingerprint(key: &str) -> Option<String> {
    let blob = key.split_ascii_whitespace().nth(1)?;
    let bytes = STANDARD
        .decode(blob)
        .or_else(|_| STANDARD_NO_PAD.decode(blob))
        .ok()?;
    Some(format!(
        "SHA256:{}",
        STANDARD_NO_PAD.encode(Sha256::digest(bytes))
    ))
}

fn record_changes(
    tx: &mut postgres::Transaction<'_>,
    server: &str,
    observed: &[(&str, BTreeSet<String>)],
) -> Result<()> {
    let before: BTreeSet<(String, String)> = tx
        .query(
            "SELECT account, fingerprint FROM installed_server_keys WHERE server_id = $1",
            &[&server],
        )?
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    let after: BTreeSet<_> = observed
        .iter()
        .flat_map(|(account, keys)| keys.iter().map(|key| (account.to_string(), key.clone())))
        .collect();
    if before == after {
        return Ok(());
    }

    let mut owners = BTreeMap::<String, BTreeSet<i32>>::new();
    for row in tx.query("SELECT user_id, public_key FROM public_keys", &[])? {
        if let Some(fingerprint) = registry_fingerprint(row.get("public_key")) {
            owners
                .entry(fingerprint)
                .or_default()
                .insert(row.get("user_id"));
        }
    }
    for (installed, changes) in [
        (true, after.difference(&before)),
        (false, before.difference(&after)),
    ] {
        for (account, fingerprint) in changes {
            let owner = owners
                .get(fingerprint)
                .filter(|ids| ids.len() == 1)
                .and_then(BTreeSet::first);
            tx.execute("INSERT INTO server_key_observations (server_id, user_id, account, fingerprint, installed)
                VALUES ($1, $2, $3, $4, $5)", &[&server, &owner, &account, &fingerprint, &installed])?;
        }
    }
    Ok(())
}

pub fn view(server_filter: &str, search: &str) -> Result<(Vec<Value>, Vec<Value>)> {
    let mut db = crate::connect()?;
    let mut tx = db
        .build_transaction()
        .isolation_level(postgres::IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()?;
    let mut registry = BTreeMap::<String, BTreeMap<i32, (String, String)>>::new();
    for row in tx.query(
        "SELECT directory_users.id, name, email, public_key FROM directory_users
         JOIN public_keys ON public_keys.user_id = directory_users.id",
        &[],
    )? {
        if let Some(fingerprint) = registry_fingerprint(row.get("public_key")) {
            registry
                .entry(fingerprint)
                .or_default()
                .insert(row.get("id"), (row.get("name"), row.get("email")));
        }
    }
    let grants: BTreeSet<(String, i32)> = tx.query("SELECT server_id, user_id FROM grants
        WHERE NOT EXISTS (SELECT 1 FROM okta_disables WHERE okta_disables.user_id = grants.user_id)", &[])?
        .iter().map(|row| (row.get(0), row.get(1))).collect();
    let term = search.to_lowercase();
    let mut observed = BTreeMap::<String, Vec<Value>>::new();
    for row in tx.query(
        "SELECT server_id, account, fingerprint FROM installed_server_keys
        WHERE $1 = '' OR server_id = $1 ORDER BY account, fingerprint",
        &[&server_filter],
    )? {
        let server: String = row.get(0);
        let account: String = row.get(1);
        let fingerprint: String = row.get(2);
        let owners = registry.get(&fingerprint);
        let member = owners
            .filter(|users| users.len() == 1)
            .and_then(BTreeMap::first_key_value)
            .map(|(&id, _)| id)
            .filter(|id| account == "project_east" && grants.contains(&(server.clone(), *id)));
        let names = owners
            .into_iter()
            .flat_map(|users| users.values())
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let owner_match =
            owners
                .into_iter()
                .flat_map(|users| users.values())
                .any(|(name, email)| {
                    name.to_lowercase().contains(&term) || email.to_lowercase().contains(&term)
                });
        if term.is_empty() || owner_match || fingerprint.to_lowercase().contains(&term) {
            observed.entry(server).or_default().push(json!({"owner": names, "account": account, "fingerprint": fingerprint, "member": member}));
        }
    }
    let mut choices = Vec::new();
    let mut servers = Vec::new();
    for row in tx.query(
        "SELECT id, project, name, key_scan_requested, key_scan_failed,
        to_char(key_scan_checked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS checked,
        coalesce(key_scan_checked_at < now() - interval '5 minutes', true) AS stale
        FROM servers ORDER BY project, name",
        &[],
    )? {
        let server: String = row.get("id");
        let choice = json!({"id": server, "project": row.get::<_, String>("project"), "name": row.get::<_, String>("name")});
        choices.push(choice.clone());
        if server_filter.is_empty() || server_filter == server {
            servers.push(json!({"server": choice, "checked": row.get::<_, Option<String>>("checked"),
                "stale": row.get::<_, bool>("stale"), "pending": row.get::<_, bool>("key_scan_requested"),
                "failed": row.get::<_, bool>("key_scan_failed"), "keys": observed.remove(&server).unwrap_or_default()}));
        }
    }
    tx.commit()?;
    Ok((choices, servers))
}
