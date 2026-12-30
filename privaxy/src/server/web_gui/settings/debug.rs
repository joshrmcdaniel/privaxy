use super::{empty, json, with_handle};
use crate::PrivaxyHandle;
use warp::{filters::BoxedFilter, http::StatusCode, Filter, Reply};

pub(super) fn create_routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    let handle = with_handle(handle);
    let get = warp::get()
        .and(warp::path::end())
        .and(handle.clone())
        .then(async |h: PrivaxyHandle| json(h.debug_settings().await));
    let put = warp::put()
        .and(warp::path::end())
        .and(warp::body::json())
        .and(handle)
        .then(async |settings, h: PrivaxyHandle| {
            empty(h.set_debug_settings(settings).await, StatusCode::NO_CONTENT)
        });
    get.or(put).boxed()
}
