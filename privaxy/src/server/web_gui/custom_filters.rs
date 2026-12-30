use super::{empty, json, with_handle};
use crate::PrivaxyHandle;
use warp::{filters::BoxedFilter, http::StatusCode, Filter, Reply};

pub(super) fn create_routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    let handle = with_handle(handle);
    let get = warp::get()
        .and(handle.clone())
        .then(async |h: PrivaxyHandle| json(h.custom_filters().await));
    let put =
        warp::put()
            .and(warp::body::json())
            .and(handle)
            .then(async |body, h: PrivaxyHandle| {
                empty(h.set_custom_filters(body).await, StatusCode::ACCEPTED)
            });
    get.or(put).boxed()
}
