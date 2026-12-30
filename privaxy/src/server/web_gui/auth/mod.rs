use super::with_handle;
use crate::{management::Account, PrivaxyHandle};
use warp::{reject::Reject, Filter};

pub mod routes;
mod session;

#[derive(Debug)]
pub struct Unauthorized;
impl Reject for Unauthorized {}

#[derive(Debug)]
pub struct ConfigUnavailable;
impl Reject for ConfigUnavailable {}

struct Credentials {
    cookie: Option<String>,
    api_key: Option<String>,
}

fn credentials() -> impl Filter<Extract = (Credentials,), Error = warp::Rejection> + Clone {
    warp::header::optional::<String>("cookie")
        .and(warp::header::optional::<String>("x-api-key"))
        .map(|cookie, api_key| Credentials { cookie, api_key })
}

impl Credentials {
    fn token(&self) -> Option<String> {
        self.cookie
            .as_deref()
            .and_then(session::extract_session_cookie)
    }

    fn username(&self, account: &Account) -> Option<String> {
        let username = account.username.as_ref()?;
        if self
            .api_key
            .as_deref()
            .is_some_and(|key| account.matches_key(key))
        {
            return Some(username.clone());
        }
        session::verify(&self.token()?, &account.signing_key)
            .ok()
            .map(|claims| claims.u)
    }
}

/// Both API-key and signed-cookie access require a configured account.
pub fn require_auth(
    handle: PrivaxyHandle,
) -> impl Filter<Extract = (), Error = warp::Rejection> + Clone {
    credentials()
        .and(with_handle(handle))
        .and_then(async |credentials: Credentials, handle: PrivaxyHandle| {
            let account = handle.account().await.map_err(|err| {
                log::error!("Auth filter could not read configuration: {err}");
                warp::reject::custom(ConfigUnavailable)
            })?;
            credentials
                .username(&account)
                .map(|_| ())
                .ok_or_else(|| warp::reject::custom(Unauthorized))
        })
        .untuple_one()
}
