mod audit;
mod inventory;
mod jira;
mod lifecycle;
mod oidc;
mod web;
mod worker;

use anyhow::{bail, Result};
use postgres::{Client, NoTls};
use std::{env, time::Duration};

fn connect() -> Result<Client> {
    let mut config: postgres::Config = env::var("DATABASE_URL")?.parse()?;
    config.connect_timeout(Duration::from_secs(5));
    Ok(config.connect(NoTls)?)
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["web"] => web::serve(),
        ["worker"] => worker::run(),
        ["jira-worker"] => jira::run(),
        ["okta-poll"] => lifecycle::poll(),
        ["okta-link", user, subject] => lifecycle::link(user.parse()?, subject),
        ["okta-replay-fixture", file] => lifecycle::replay(file),
        _ => bail!("Usage: access-portal web|worker|jira-worker|okta-poll|okta-link USER_ID OKTA_ID|okta-replay-fixture FILE"),
    }
}
