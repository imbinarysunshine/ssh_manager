use anyhow::{bail, Result};
use serde_json::json;
use std::{fs, process::Command, thread, time::Duration};
use wait_timeout::ChildExt;

fn apply(server: &str, keys: Vec<String>) -> Result<()> {
    let directory = tempfile::tempdir()?;
    let inventory_file = directory.path().join("inventory.yml");
    let state_file = directory.path().join("state.json");
    let inventory = json!({"all": {"children": {"sftp_servers": {"hosts": {(server): {
        "ansible_user": "root",
        "ansible_ssh_private_key_file": "/keys/admin",
        "ansible_python_interpreter": "/usr/bin/python3",
        "ansible_ssh_common_args": format!("-o UserKnownHostsFile=/public/known_hosts.{server}"),
        "managed_accounts": ["project_east", "project_west"],
        "managed_key_dir": "/etc/ssh/authorized_keys"
    }}}}}});
    fs::write(&inventory_file, inventory.to_string())?;
    fs::write(
        &state_file,
        json!({"managed_keys": {"project_east": keys, "project_west": []}}).to_string(),
    )?;
    for play in ["reconcile", "verify"] {
        let mut child = Command::new("ansible-playbook")
            .arg("-i")
            .arg(&inventory_file)
            .arg(format!("ansible/{play}.yml"))
            .arg("-e")
            .arg(format!("@{}", state_file.display()))
            .spawn()?;
        match child.wait_timeout(Duration::from_secs(60))? {
            Some(status) if status.success() => (),
            Some(status) => bail!("{play} exited with {status}"),
            None => {
                let _ = child.kill();
                child.wait()?;
                bail!("{play} timed out");
            }
        }
    }
    Ok(())
}

fn process_okta_disable() -> Result<bool> {
    let mut db = crate::connect()?;
    let mut tx = db.transaction()?;
    let Some(event) = tx.query_opt(
        "SELECT user_id FROM okta_disables JOIN directory_users ON directory_users.id = user_id
         WHERE processed_at IS NULL ORDER BY okta_disables.disabled_at
         LIMIT 1 FOR UPDATE OF directory_users SKIP LOCKED",
        &[],
    )?
    else {
        return Ok(false);
    };
    let user: i32 = event.get(0);
    tx.execute(
        "UPDATE directory_users SET disabled_at = okta_disables.disabled_at FROM okta_disables
         WHERE id = $1 AND okta_disables.user_id = id",
        &[&user],
    )?;
    tx.execute("DELETE FROM grants WHERE user_id = $1", &[&user])?;
    tx.execute(
        "UPDATE proposals SET status = 'rejected', reviewer = 'Okta: user disabled', decided_at = clock_timestamp()
         WHERE user_id = $1 AND status = 'pending'", &[&user],
    )?;
    // Verify all managed servers, including those with no recorded grants for this user.
    tx.query("SELECT id FROM servers ORDER BY id FOR UPDATE", &[])?;
    tx.execute(
        "WITH revisions AS (
            UPDATE servers SET desired_revision = desired_revision + 1, retry_at = clock_timestamp(), last_error = NULL
            RETURNING id, desired_revision
         ) INSERT INTO revocation_targets (user_id, server_id, revision)
         SELECT $1, id, desired_revision FROM revisions", &[&user],
    )?;
    tx.execute(
        "UPDATE okta_disables SET processed_at = clock_timestamp() WHERE user_id = $1",
        &[&user],
    )?;
    tx.commit()?;
    Ok(true)
}

fn reconcile_next() -> Result<bool> {
    let mut db = crate::connect()?;
    // The server row also serializes approvals against deployment of older revisions.
    let mut tx = db.transaction()?;
    let Some(row) = tx.query_opt(
        "SELECT id, desired_revision FROM servers WHERE retry_at <= now() AND
         (desired_revision > applied_revision OR verified_at IS NULL OR verified_at < now() - interval '5 minutes')
         ORDER BY (SELECT min(okta_disables.disabled_at) FROM revocation_targets
                   JOIN okta_disables USING (user_id)
                   WHERE server_id = servers.id AND revocation_targets.verified_at IS NULL) NULLS LAST,
                  (desired_revision > applied_revision) DESC, retry_at, id
         LIMIT 1 FOR UPDATE OF servers SKIP LOCKED", &[],
    )? else { return Ok(false) };
    let server: String = row.get("id");
    let revision: i32 = row.get("desired_revision");
    let keys = tx
        .query(
            "SELECT public_key FROM public_keys JOIN grants USING (user_id)
         JOIN directory_users ON directory_users.id = grants.user_id
         WHERE server_id = $1 AND directory_users.disabled_at IS NULL ORDER BY public_key",
            &[&server],
        )?
        .iter()
        .map(|row| row.get(0))
        .collect();
    if let Err(error) = apply(&server, keys) {
        eprintln!("{server} deployment failed: {error:#}");
        tx.execute(
            "UPDATE servers SET last_error = 'Ansible deployment or verification failed',
             retry_at = clock_timestamp() + interval '15 seconds' WHERE id = $1",
            &[&server],
        )?;
    } else {
        tx.execute(
            "UPDATE servers SET applied_revision = $1, last_error = NULL, verified_at = clock_timestamp(),
                key_scan_requested = true WHERE id = $2",
            &[&revision, &server],
        )?;
        tx.execute(
            "UPDATE revocation_targets SET verified_at = clock_timestamp()
             WHERE server_id = $1 AND revision <= $2 AND verified_at IS NULL",
            &[&server, &revision],
        )?;
        tx.execute(
            "UPDATE proposals AS pending SET deployment_status = CASE WHEN EXISTS (
                 SELECT 1 FROM proposals AS later WHERE later.server_id = pending.server_id
                 AND later.user_id = pending.user_id AND later.revision > pending.revision AND later.revision <= $1
             ) THEN 'superseded' ELSE 'verified' END, deployment_at = clock_timestamp()
             WHERE pending.server_id = $2 AND pending.status = 'approved'
             AND pending.deployment_status IS NULL AND pending.revision <= $1", &[&revision, &server],
        )?;
    }
    tx.commit()?;
    Ok(true)
}

pub fn run() -> Result<()> {
    loop {
        if let Err(error) = process_okta_disable() {
            eprintln!("Okta disable processing failed: {error:#}");
        }
        let deployed = reconcile_next().unwrap_or_else(|error| {
            eprintln!("Reconciliation failed: {error:#}");
            false
        });
        let scanned = crate::inventory::scan_next().unwrap_or_else(|error| {
            eprintln!("Key inventory update failed: {error:#}");
            false
        });
        if !deployed && !scanned {
            thread::sleep(Duration::from_secs(2));
        }
    }
}
