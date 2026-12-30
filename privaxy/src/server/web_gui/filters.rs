use super::{empty, error, json, with_handle};
use crate::PrivaxyHandle;
use warp::{filters::BoxedFilter, http::StatusCode, Filter, Reply};

pub(super) fn create_routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    let handle = with_handle(handle);
    let status = warp::path!("status")
        .and(warp::get())
        .and(handle.clone())
        .map(|h: PrivaxyHandle| {
            warp::reply::with_header(
                warp::reply::json(&h.filter_status()),
                "cache-control",
                "no-store",
            )
        });
    let refresh = warp::path!("refresh")
        .and(warp::post())
        .and(handle.clone())
        .then(async |h: PrivaxyHandle| match h.refresh_filters().await {
            Ok(refresh) => {
                warp::reply::with_status(warp::reply::json(&refresh.summary), StatusCode::ACCEPTED)
                    .into_response()
            }
            Err(err) => error(err),
        });
    let failures = warp::path!("failures")
        .and(warp::get())
        .and(handle.clone())
        .map(|h: PrivaxyHandle| warp::reply::json(&h.filter_failures()));
    let get = warp::path::end()
        .and(warp::get())
        .and(handle.clone())
        .then(async |h: PrivaxyHandle| json(h.filters().await));
    let put = warp::path::end()
        .and(warp::put())
        .and(warp::body::json())
        .and(handle.clone())
        .then(async |body, h: PrivaxyHandle| {
            empty(h.set_filter_status(body).await, StatusCode::ACCEPTED)
        });
    let post = warp::path::end()
        .and(warp::post())
        .and(warp::body::json())
        .and(handle.clone())
        .then(async |body, h: PrivaxyHandle| empty(h.add_filter(body).await, StatusCode::CREATED));
    let patch = warp::path::end()
        .and(warp::patch())
        .and(warp::body::json())
        .and(handle.clone())
        .then(async |body, h: PrivaxyHandle| empty(h.update_filter(body).await, StatusCode::OK));
    let delete = warp::path::end()
        .and(warp::delete())
        .and(warp::body::json())
        .and(handle)
        .then(async |body, h: PrivaxyHandle| {
            empty(h.delete_filter(body).await, StatusCode::NO_CONTENT)
        });
    status
        .or(refresh)
        .or(failures)
        .or(get)
        .or(put)
        .or(post)
        .or(patch)
        .or(delete)
        .boxed()
}
