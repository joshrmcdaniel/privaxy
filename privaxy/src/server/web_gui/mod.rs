use crate::{ManagementError, PrivaxyHandle};
use include_dir::{include_dir, Dir};
use privaxy_types::ApiError;
use warp::filters::BoxedFilter;
use warp::http::Response;
use warp::path::Tail;
use warp::{http, Filter, Reply};

mod auth;
mod blocking_enabled;
mod custom_filters;
mod events;
mod exclusions;
mod filterlists;
mod filters;
mod history;
mod inclusions;
pub(crate) mod listener;
mod pac;
mod settings;
mod tls_failures;
mod userscripts;
mod version;

pub const WEBAPP_FRONTEND_DIR: Dir<'_> = include_dir!("web_frontend/dist");

pub(crate) fn get_frontend(handle: PrivaxyHandle) -> BoxedFilter<(impl warp::Reply,)> {
    let static_files_routes = create_static_routes();

    let cors = warp::cors()
        .allow_any_origin()
        .allow_methods(vec!["GET", "PUT", "POST", "PATCH", "DELETE"])
        .allow_headers(vec![
            http::header::CONTENT_TYPE,
            http::header::CONTENT_LENGTH,
            http::header::DATE,
        ]);

    let api_routes = create_api_routes(handle.clone());

    let pac_route = pac::create_routes(handle);

    api_routes
        .or(pac_route)
        .or(static_files_routes)
        .with(cors)
        .boxed()
}

fn create_static_routes() -> BoxedFilter<(impl warp::Reply,)> {
    warp::get()
        .and(warp::path::tail())
        .map(move |tail: Tail| {
            let tail_str = tail.as_str();

            let file_contents = match WEBAPP_FRONTEND_DIR.get_file(tail_str) {
                Some(file) => file.contents().to_vec(),
                None => {
                    let index_html = WEBAPP_FRONTEND_DIR.get_file("index.html").unwrap();
                    index_html.contents().to_vec()
                }
            };

            let mime = mime_guess::from_path(tail_str).first_raw().unwrap_or("");

            Response::builder()
                .header(http::header::CONTENT_TYPE, mime)
                .body(file_contents)
        })
        .boxed()
}

fn create_api_routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    let def_headers =
        warp::filters::reply::default_header(http::header::CONTENT_TYPE, "application/json");
    let api_path = warp::path("api");

    let auth_routes = warp::path("auth").and(auth::routes::create_routes(handle.clone()));
    let require_auth = auth::require_auth(handle.clone());

    let version_route = warp::path!("version")
        .and(warp::get())
        .and(require_auth.clone())
        .and(with_handle(handle.clone()))
        .map(version::version);
    let updates_route = warp::path("updates")
        .and(require_auth.clone())
        .and(version::updates(handle.clone()));
    let version_routes = version_route.or(updates_route).boxed();

    let events_route = warp::path("events")
        .and(require_auth.clone())
        .and(warp::ws())
        .and(with_handle(handle.clone()))
        .map(|ws: warp::ws::Ws, h: PrivaxyHandle| {
            ws.on_upgrade(move |socket| events::send(socket, h.watch_requests()))
        });

    let history_route = warp::path("history")
        .and(require_auth.clone())
        .and(history::routes(handle.clone()));
    let statistics_settings_route = warp::path!("settings" / "statistics" / ..)
        .and(require_auth.clone())
        .and(history::settings_routes(handle.clone()));

    let statistics_route = warp::path!("statistics")
        .and(require_auth.clone())
        .and(warp::ws())
        .and(with_handle(handle.clone()))
        .map(|ws: warp::ws::Ws, h: PrivaxyHandle| {
            ws.on_upgrade(move |socket| events::send(socket, h.watch_statistics()))
        });

    let logs_route = warp::path("logs")
        .and(require_auth.clone())
        .and(warp::ws())
        .and(with_handle(handle.clone()))
        .map(|ws: warp::ws::Ws, h: PrivaxyHandle| {
            ws.on_upgrade(move |socket| events::send(socket, h.watch_logs()))
        });

    let filters_route = warp::path("filters")
        .and(require_auth.clone())
        .and(filters::create_routes(handle.clone()));
    let custom_filters_route = warp::path("custom-filters")
        .and(require_auth.clone())
        .and(custom_filters::create_routes(handle.clone()));
    let exclusions_route = warp::path("exclusions")
        .and(require_auth.clone())
        .and(exclusions::create_routes(handle.clone()));
    let inclusions_route = warp::path("inclusions")
        .and(require_auth.clone())
        .and(inclusions::create_routes(handle.clone()));

    let settings_route = warp::path("settings")
        .and(require_auth.clone())
        .and(settings::create_routes(handle.clone()));

    let blocking_enabled_route = warp::path("blocking-enabled")
        .and(require_auth.clone())
        .and(blocking_enabled::create_routes(handle.clone()));
    let tls_failures_route = warp::path("tls-failures")
        .and(require_auth.clone())
        .and(tls_failures::create_routes(handle.clone()));

    let options_route = warp::options().map(|| "");

    let filterlists_route = warp::path("filterlists")
        .and(require_auth.clone())
        .and(filterlists::create_routes(handle.clone()));

    let userscripts_route = warp::path("userscripts")
        .and(require_auth.clone())
        .and(userscripts::create_routes(handle));

    // Note: `.recover` is attached to the inner combinator, NOT to the
    // outer `api_path.and(...)`. If we attached it to the outer filter,
    // recover would also fire when `api_path` itself didn't match (e.g.
    // a request to `/`), turning every non-API request into a JSON 404
    // and preventing the static-files branch from serving the SPA.
    let api_inner = auth_routes
        .or(version_routes)
        .or(events_route)
        .or(statistics_route)
        .or(history_route)
        .or(statistics_settings_route)
        .or(logs_route)
        .or(filters_route)
        .or(custom_filters_route)
        .or(exclusions_route)
        .or(inclusions_route)
        .or(blocking_enabled_route)
        .or(tls_failures_route)
        .or(settings_route)
        .or(options_route)
        .or(filterlists_route)
        .or(userscripts_route)
        .recover(handle_rejection);

    api_path.and(api_inner).with(def_headers).boxed()
}

async fn handle_rejection(err: warp::Rejection) -> Result<warp::reply::Response, warp::Rejection> {
    if err.find::<auth::Unauthorized>().is_some() {
        return Ok(json_status(
            http::StatusCode::UNAUTHORIZED,
            "unauthenticated",
        ));
    }
    if err.find::<auth::ConfigUnavailable>().is_some() {
        return Ok(json_status(
            http::StatusCode::INTERNAL_SERVER_ERROR,
            "configuration unavailable",
        ));
    }
    // Unknown or malformed API requests must not fall through to the SPA.
    Ok(json_status(http::StatusCode::NOT_FOUND, "Not found"))
}

fn json_status(status: http::StatusCode, message: &str) -> warp::reply::Response {
    warp::reply::with_status(
        warp::reply::json(&ApiError {
            error: message.to_owned(),
        }),
        status,
    )
    .into_response()
}

fn with_handle(
    handle: PrivaxyHandle,
) -> impl Filter<Extract = (PrivaxyHandle,), Error = std::convert::Infallible> + Clone {
    warp::any().map(move || handle.clone())
}

fn error(err: ManagementError) -> warp::reply::Response {
    use http::StatusCode;
    let status = match err {
        ManagementError::Invalid(_) => StatusCode::UNPROCESSABLE_ENTITY,
        ManagementError::Conflict(_) => StatusCode::CONFLICT,
        ManagementError::Forbidden(_) => StatusCode::FORBIDDEN,
        ManagementError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
        ManagementError::Read(_)
        | ManagementError::Save(_)
        | ManagementError::Apply(_)
        | ManagementError::Upstream(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    json_status(status, &err.to_string())
}

fn json<T: serde::Serialize>(result: Result<T, ManagementError>) -> warp::reply::Response {
    match result {
        Ok(value) => warp::reply::json(&value).into_response(),
        Err(err) => error(err),
    }
}

fn empty<T>(result: Result<T, ManagementError>, status: http::StatusCode) -> warp::reply::Response {
    match result {
        Ok(_) => status.into_response(),
        Err(err) => error(err),
    }
}
