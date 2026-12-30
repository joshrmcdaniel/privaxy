use super::{empty, json, with_handle};
use crate::PrivaxyHandle;
use warp::{filters::BoxedFilter, http::StatusCode, Filter, Reply};

pub(super) fn create_routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    let handle = with_handle(handle);
    let get = warp::path::end()
        .and(warp::get())
        .and(handle.clone())
        .then(async |h: PrivaxyHandle| json(h.inclusions().await));
    let put = warp::path::end()
        .and(warp::put())
        .and(warp::body::content_length_limit(1024 * 1024))
        .and(warp::body::json())
        .and(handle)
        .then(async |settings, h: PrivaxyHandle| {
            empty(h.set_inclusions(settings).await, StatusCode::ACCEPTED)
        });
    get.or(put).boxed()
}
