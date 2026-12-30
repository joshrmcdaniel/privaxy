use crate::PrivaxyHandle;
use warp::{filters::BoxedFilter, http, Filter, Reply};

pub(super) fn create_routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    warp::path!("proxy.pac")
        .or(warp::path!("wpad.dat"))
        .unify()
        .and(warp::get())
        .and(super::with_handle(handle))
        .and_then(render_pac)
        .boxed()
}

async fn render_pac(handle: PrivaxyHandle) -> Result<impl Reply, warp::Rejection> {
    let script = handle.hosted_pac().await.map_err(|err| {
        log::error!("PAC: {err}");
        warp::reject()
    })?;
    let response = http::Response::builder();
    Ok(match script {
        Some(body) => response
            .header(
                http::header::CONTENT_TYPE,
                "application/x-ns-proxy-autoconfig",
            )
            .header(http::header::CACHE_CONTROL, "no-cache")
            .body(body),
        None => response
            .status(http::StatusCode::NOT_FOUND)
            .header(http::header::CONTENT_TYPE, "text/plain")
            .body(String::new()),
    })
}
