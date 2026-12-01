use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use openidconnect::{
    core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata},
    reqwest, AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce,
    OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse,
};
use serde_json::Value;
use std::{
    env, fs,
    time::{Duration, Instant},
};
use url::Url;

pub struct Okta {
    issuer: IssuerUrl,
    client: ClientId,
    secret: ClientSecret,
    redirect: RedirectUrl,
    origin: Url,
    http: reqwest::blocking::Client,
}

#[derive(Clone)]
pub struct Pending {
    state: String,
    nonce: String,
    verifier: String,
    deadline: Instant,
}

impl Pending {
    pub fn matches(&self, state: &str) -> bool {
        self.deadline > Instant::now() && self.state == state
    }
}

pub struct Identity {
    pub subject: String,
    pub label: String,
    pub security: bool,
    pub expires: Instant,
}

pub(crate) fn read_secret<'a>(contents: &'a str, variable: &str) -> Result<&'a str> {
    let mut entries = contents
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let entry = entries.next().context("The secret file is empty")?;
    if entries.next().is_some() {
        bail!("The secret file must contain one secret");
    }
    let value = entry
        .strip_prefix(variable)
        .and_then(|entry| entry.strip_prefix('='))
        .unwrap_or(entry)
        .trim();
    let value = ['\'', '"']
        .into_iter()
        .find_map(|quote| {
            value
                .strip_prefix(quote)
                .and_then(|value| value.strip_suffix(quote))
        })
        .unwrap_or(value);
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        bail!("The credential is invalid or empty");
    }
    Ok(value)
}

impl Okta {
    pub fn from_env() -> Result<Option<Self>> {
        match env::var("PORTAL_AUTH").as_deref() {
            Ok("okta") => (),
            Ok("demo") | Err(env::VarError::NotPresent) => return Ok(None),
            _ => bail!("PORTAL_AUTH must be demo or okta"),
        }
        let issuer = IssuerUrl::new(env::var("OKTA_ISSUER").context("Set OKTA_ISSUER")?)?;
        if issuer.url().scheme() != "https"
            || issuer.url().host_str().is_none()
            || !issuer.url().username().is_empty()
            || issuer.url().password().is_some()
            || issuer.url().query().is_some()
            || issuer.url().fragment().is_some()
        {
            bail!("OKTA_ISSUER must be a valid HTTPS issuer URL");
        }
        let client = env::var("OKTA_CLIENT_ID").context("Set OKTA_CLIENT_ID")?;
        let file = env::var("OKTA_CLIENT_SECRET_FILE").context("Set OKTA_CLIENT_SECRET_FILE")?;
        let secret =
            fs::read_to_string(file).context("Could not read the Okta client secret file")?;
        let secret = read_secret(&secret, "OKTA_CLIENT_SECRET")?;
        if client.trim().is_empty() {
            bail!("Okta client ID must be set");
        }
        let origin = Url::parse(
            &env::var("PORTAL_ORIGIN").unwrap_or_else(|_| "http://localhost:8080".into()),
        )?;
        let loopback = matches!(origin.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if !(origin.scheme() == "https" || origin.scheme() == "http" && loopback)
            || origin.host_str().is_none()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
            || !origin.username().is_empty()
            || origin.password().is_some()
        {
            bail!("PORTAL_ORIGIN must be an HTTPS origin or an HTTP loopback origin");
        }
        let redirect = RedirectUrl::from_url(origin.join("/oidc/callback")?);
        let http = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(Some(Self {
            issuer,
            client: ClientId::new(client),
            secret: ClientSecret::new(secret.into()),
            redirect,
            origin,
            http,
        }))
    }

    pub fn login_url(&self, destination: Option<&str>) -> String {
        let mut url = self.origin.join("/login").expect("valid portal origin");
        if let Some(destination) = destination {
            url.query_pairs_mut().append_pair("next", destination);
        }
        url.into()
    }

    pub fn cookie_is_secure(&self) -> bool {
        self.origin.scheme() == "https"
    }

    pub fn matches_host(&self, host: &str) -> bool {
        let origin_host = &self.origin[url::Position::BeforeHost..url::Position::AfterPort];
        host.eq_ignore_ascii_case(origin_host)
    }

    pub fn begin(&self) -> Result<(String, Pending)> {
        let metadata = CoreProviderMetadata::discover(&self.issuer, &self.http)?;
        let client = CoreClient::from_provider_metadata(
            metadata,
            self.client.clone(),
            Some(self.secret.clone()),
        )
        .set_redirect_uri(self.redirect.clone());
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let (url, state, nonce) = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .add_scope(Scope::new("email".into()))
            .add_scope(Scope::new("groups".into()))
            .set_pkce_challenge(challenge)
            .url();
        Ok((
            url.into(),
            Pending {
                state: state.secret().to_owned(),
                nonce: nonce.secret().to_owned(),
                verifier: verifier.secret().to_owned(),
                deadline: Instant::now() + Duration::from_secs(600),
            },
        ))
    }

    pub fn complete(&self, code: String, pending: Pending) -> Result<Option<Identity>> {
        let metadata = CoreProviderMetadata::discover(&self.issuer, &self.http)?;
        let client = CoreClient::from_provider_metadata(
            metadata,
            self.client.clone(),
            Some(self.secret.clone()),
        )
        .set_redirect_uri(self.redirect.clone());
        let tokens = client
            .exchange_code(AuthorizationCode::new(code))?
            .set_pkce_verifier(PkceCodeVerifier::new(pending.verifier))
            .request(&self.http)
            .map_err(|_| anyhow!("Okta token exchange failed"))?;
        let id_token = tokens
            .id_token()
            .context("Okta did not return an ID token")?;
        let verifier = client.id_token_verifier();
        let claims = id_token
            .claims(&verifier, &Nonce::new(pending.nonce))
            .context("Invalid Okta ID token")?;
        if let Some(expected) = claims.access_token_hash() {
            let actual = openidconnect::AccessTokenHash::from_token(
                tokens.access_token(),
                id_token.signing_alg()?,
                id_token.signing_key(&verifier)?,
            )?;
            if actual != *expected {
                bail!("Invalid Okta access token hash");
            }
        }

        // Read the nonstandard groups claim from the same token the library just verified.
        let jwt = id_token.to_string();
        let payload = jwt
            .split('.')
            .nth(1)
            .context("Missing Okta ID token payload")?;
        let payload: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload)?)?;
        let has_group = |group: &str| {
            payload["groups"]
                .as_array()
                .is_some_and(|groups| groups.iter().any(|value| value.as_str() == Some(group)))
        };
        let security = has_group("SFTP-Portal-Security");
        if !security && !has_group("SFTP-Portal-Requesters") {
            return Ok(None);
        }
        let subject = claims.subject().as_str().to_owned();
        let label = claims
            .email()
            .filter(|_| claims.email_verified() == Some(true))
            .map(|email| email.as_str().to_owned())
            .unwrap_or_else(|| subject.clone());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let remaining = u64::try_from(claims.expiration().timestamp())
            .unwrap_or(0)
            .saturating_sub(now);
        Ok(Some(Identity {
            subject,
            label,
            security,
            expires: Instant::now() + Duration::from_secs(remaining.min(3600)),
        }))
    }
}
