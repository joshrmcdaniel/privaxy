use super::{empty, json, with_handle};
use crate::PrivaxyHandle;
use warp::{filters::BoxedFilter, http::StatusCode, Filter, Reply};

pub(super) fn create_routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    let handle = with_handle(handle);
    let defaults = warp::path!("defaults")
        .and(warp::get())
        .and(handle.clone())
        .map(|h: PrivaxyHandle| warp::reply::json(&h.default_exclusions()));
    let get = warp::path::end()
        .and(warp::get())
        .and(handle.clone())
        .then(async |h: PrivaxyHandle| json(h.exclusions().await));
    let put = warp::path::end()
        .and(warp::put())
        .and(warp::body::json())
        .and(handle.clone())
        .then(async |entries, h: PrivaxyHandle| {
            empty(h.set_exclusions(entries).await, StatusCode::ACCEPTED)
        });
    let add = warp::path!("add")
        .and(warp::post())
        .and(warp::body::content_length_limit(4096))
        .and(warp::body::json())
        .and(handle)
        .then(async |host, h: PrivaxyHandle| json(h.add_exclusion(host).await));
    defaults.or(get).or(put).or(add).boxed()
}
