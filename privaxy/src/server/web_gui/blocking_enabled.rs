use super::with_handle;
use crate::PrivaxyHandle;
use warp::{filters::BoxedFilter, http::StatusCode, Filter, Reply};

pub(super) fn create_routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    let handle = with_handle(handle);
    warp::get()
        .and(handle.clone())
        .map(|h: PrivaxyHandle| warp::reply::json(&h.blocking_enabled()))
        .or(warp::put()
            .and(warp::body::json())
            .and(handle)
            .map(|enabled, h: PrivaxyHandle| {
                h.set_blocking_enabled(enabled);
                StatusCode::NO_CONTENT
            }))
        .boxed()
}
