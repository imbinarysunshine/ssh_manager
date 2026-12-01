use anyhow::Result;
use serde_json::{json, Value};

pub const PAGE_SIZE: i64 = 50;
pub const MAX_PAGE: i64 = 10_000;

pub fn search(filters: [&str; 4], page: i64) -> Result<(Vec<Value>, bool)> {
    let [server, user, requester, approver] = filters;
    let mut db = crate::connect()?;
    let mut tx = db.build_transaction().read_only(true).start()?;
    let rows = tx.query(
        "SELECT a.action, a.requester, a.approver, a.actor, a.detail, a.reference,
                a.server_id, s.project, s.name AS server_name, u.name AS user_name, u.email,
                to_char(a.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS time
         FROM access_audit a LEFT JOIN servers s ON s.id = a.server_id
         LEFT JOIN directory_users u ON u.id = a.user_id
         WHERE ($1 = '' OR strpos(lower(concat_ws(' ', s.id, s.project, s.name)), lower($1)) > 0)
           AND ($2 = '' OR strpos(lower(concat_ws(' ', u.name, u.email)), lower($2)) > 0)
           AND ($3 = '' OR strpos(lower(coalesce(a.requester, '')), lower($3)) > 0)
           AND ($4 = '' OR strpos(lower(coalesce(a.approver, '')), lower($4)) > 0)
         ORDER BY a.occurred_at DESC NULLS LAST, a.sort_id DESC LIMIT $5 OFFSET $6",
        &[
            &server,
            &user,
            &requester,
            &approver,
            &(PAGE_SIZE + 1),
            &((page - 1) * PAGE_SIZE),
        ],
    )?;
    let has_next = rows.len() > PAGE_SIZE as usize && page < MAX_PAGE;
    let entries = rows.iter().take(PAGE_SIZE as usize).map(|row| json!({
        "action": row.get::<_, String>("action"), "detail": row.get::<_, String>("detail"),
        "actor": row.get::<_, Option<String>>("actor"), "requester": row.get::<_, Option<String>>("requester"),
        "approver": row.get::<_, Option<String>>("approver"), "time": row.get::<_, Option<String>>("time"),
        "reference": row.get::<_, Option<String>>("reference"), "server": row.get::<_, Option<String>>("server_id"),
        "project": row.get::<_, Option<String>>("project"), "server_name": row.get::<_, Option<String>>("server_name"),
        "user": row.get::<_, Option<String>>("user_name"), "email": row.get::<_, Option<String>>("email"),
    })).collect();
    tx.commit()?;
    Ok((entries, has_next))
}
