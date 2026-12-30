use super::{empty, json, with_handle};
use crate::PrivaxyHandle;
use warp::{filters::BoxedFilter, http::StatusCode, Filter, Reply};

pub(super) fn create_routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    let handle = with_handle(handle);
    let get = warp::get()
        .and(warp::path::end())
        .and(handle.clone())
        .then(async |h: PrivaxyHandle| json(h.pac_settings().await));
    let put = warp::put()
        .and(warp::path::end())
        .and(warp::body::json())
        .and(handle)
        .then(async |request, h: PrivaxyHandle| {
            empty(h.update_pac_settings(request).await, StatusCode::NO_CONTENT)
        });
    get.or(put).boxed()
}
