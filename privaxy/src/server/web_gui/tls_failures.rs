use super::{empty, with_handle};
use crate::PrivaxyHandle;
use warp::{filters::BoxedFilter, http::StatusCode, Filter, Reply};

pub(super) fn create_routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    let handle = with_handle(handle);
    let get = warp::path::end()
        .and(warp::get())
        .and(handle.clone())
        .map(|h: PrivaxyHandle| warp::reply::json(&h.tls_failures()));
    let ignore = warp::path!("ignore")
        .and(warp::post())
        .and(warp::body::content_length_limit(4096))
        .and(warp::body::json())
        .and(handle)
        .then(async |host, h: PrivaxyHandle| {
            empty(h.ignore_tls_failure(host).await, StatusCode::ACCEPTED)
        });
    get.or(ignore).boxed()
}
