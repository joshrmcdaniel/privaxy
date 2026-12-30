use super::{json_status, with_handle};
use crate::PrivaxyHandle;
use warp::{filters::BoxedFilter, http::StatusCode, Filter, Reply};

pub(super) fn version(handle: PrivaxyHandle) -> impl Reply {
    warp::reply::with_header(
        warp::reply::json(&handle.version()),
        "cache-control",
        "no-store",
    )
}

pub(super) fn updates(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    warp::path::end()
        .and(warp::get())
        .and(with_handle(handle))
        .then(async |h: PrivaxyHandle| match h.check_updates().await {
            Ok(update) => warp::reply::json(&update).into_response(),
            Err(err) => json_status(StatusCode::BAD_GATEWAY, &err.to_string()),
        })
        .with(warp::reply::with::header("cache-control", "no-store"))
        .boxed()
}
