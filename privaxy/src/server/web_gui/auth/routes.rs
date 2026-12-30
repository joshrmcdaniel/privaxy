use super::{
    credentials,
    session::{build_logout_cookie, build_session_cookie, issue_token, verify},
    Credentials,
};
use crate::{
    management::Account,
    web_gui::{json_status, with_handle},
    ManagementError, PrivaxyHandle,
};
use privaxy_types::auth::AuthStatusResponse;
use warp::{filters::BoxedFilter, http::StatusCode, reply::Response, Filter, Reply};

pub fn create_routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    let handle = with_handle(handle);
    let status = warp::path!("status")
        .and(warp::get())
        .and(credentials())
        .and(handle.clone())
        .then(get_status);
    let setup = warp::path!("setup")
        .and(warp::post())
        .and(warp::body::json())
        .and(handle.clone())
        .then(async |body, h: PrivaxyHandle| {
            session_response(h.setup(body).await, StatusCode::CREATED)
        });
    let login = warp::path!("login")
        .and(warp::post())
        .and(warp::body::json())
        .and(handle.clone())
        .then(async |body, h: PrivaxyHandle| session_response(h.login(body).await, StatusCode::OK));
    let logout = warp::path!("logout")
        .and(warp::post())
        .and(handle.clone())
        .then(async |h: PrivaxyHandle| {
            let secure = h.account().await.is_ok_and(|account| account.secure);
            warp::reply::with_header(
                StatusCode::NO_CONTENT,
                "Set-Cookie",
                build_logout_cookie(secure),
            )
        });

    // Account writes authorize inside the handle's read-modify-write operation.
    let password = warp::path!("change-password")
        .and(warp::post())
        .and(credentials())
        .and(warp::body::json())
        .and(handle.clone())
        .then(async |auth: Credentials, body, h: PrivaxyHandle| {
            let result = h
                .change_password_if(body, |account| auth.username(account))
                .await;
            session_response(result, StatusCode::OK)
        });
    let key = warp::path!("api-key")
        .and(warp::get())
        .map(|| false)
        .or(warp::path!("rotate-api-key").and(warp::post()).map(|| true))
        .unify()
        .and(credentials())
        .and(handle)
        .then(async |rotate, auth: Credentials, h: PrivaxyHandle| {
            match h
                .api_key_if(rotate, |account| auth.username(account).is_some())
                .await
            {
                Ok(key) => warp::reply::json(&key).into_response(),
                Err(err) => auth_error(err),
            }
        });

    status
        .or(setup)
        .or(login)
        .or(logout)
        .or(password)
        .or(key)
        .boxed()
}

async fn get_status(auth: Credentials, handle: PrivaxyHandle) -> Response {
    let account = match handle.account().await {
        Ok(account) => account,
        Err(err) => return auth_error(err),
    };
    let username = auth.username(&account);
    let authenticated = username.is_some();
    let response = warp::reply::json(&AuthStatusResponse {
        authenticated,
        setup_required: account.username.is_none(),
        username,
    });
    if !authenticated
        && auth
            .token()
            .is_some_and(|token| verify(&token, &account.signing_key).is_err())
    {
        return warp::reply::with_header(
            response,
            "Set-Cookie",
            build_logout_cookie(account.secure),
        )
        .into_response();
    }
    response.into_response()
}

fn session_response(account: Result<Account, ManagementError>, status: StatusCode) -> Response {
    let account = match account {
        Ok(account) => account,
        Err(err) => return auth_error(err),
    };
    let Some(username) = account.username else {
        return json_status(StatusCode::UNAUTHORIZED, "Unauthenticated").into_response();
    };
    let token = issue_token(&username, &account.signing_key);
    let cookie = build_session_cookie(&token, account.secure);
    let response = warp::reply::json(&AuthStatusResponse {
        authenticated: true,
        setup_required: false,
        username: Some(username),
    });
    warp::reply::with_status(
        warp::reply::with_header(response, "Set-Cookie", cookie),
        status,
    )
    .into_response()
}

fn auth_error(err: ManagementError) -> Response {
    match err {
        ManagementError::Invalid(message) => {
            json_status(StatusCode::BAD_REQUEST, &message).into_response()
        }
        ManagementError::Unauthorized(_) | ManagementError::Conflict(_) => super::super::error(err),
        err => {
            log::error!("Account operation failed: {err}");
            json_status(StatusCode::INTERNAL_SERVER_ERROR, "Internal error").into_response()
        }
    }
}
