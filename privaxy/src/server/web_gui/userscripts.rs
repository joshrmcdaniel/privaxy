use super::{empty, error, json, with_handle};
use crate::PrivaxyHandle;
use warp::{filters::BoxedFilter, http::StatusCode, Filter, Reply};

pub(super) fn create_routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    let handle = with_handle(handle);
    let engine = warp::path!("enabled")
        .and(warp::put())
        .and(warp::body::json())
        .and(handle.clone())
        .then(async |request, h: PrivaxyHandle| {
            empty(h.set_userscript_engine(request).await, StatusCode::ACCEPTED)
        });
    let refresh = warp::path!("update")
        .and(warp::post())
        .and(warp::body::json())
        .and(handle.clone())
        .then(async |request, h: PrivaxyHandle| json(h.refresh_userscripts(request).await));
    let body = warp::path!(String / "body")
        .and(warp::get())
        .and(handle.clone())
        .then(
            async |file: String, h: PrivaxyHandle| match h.userscript_body(&file).await {
                Ok(body) => {
                    warp::reply::with_header(body, "content-type", "text/plain; charset=utf-8")
                        .into_response()
                }
                Err(err) => error(err),
            },
        );
    let get = warp::path::end()
        .and(warp::get())
        .and(handle.clone())
        .then(async |h: PrivaxyHandle| json(h.userscripts().await));
    let put = warp::path::end()
        .and(warp::put())
        .and(warp::body::json())
        .and(handle.clone())
        .then(async |request, h: PrivaxyHandle| {
            empty(h.set_userscript_status(request).await, StatusCode::ACCEPTED)
        });
    let post = warp::path::end()
        .and(warp::post())
        .and(warp::body::json())
        .and(handle.clone())
        .then(async |request, h: PrivaxyHandle| {
            empty(h.add_userscript(request).await, StatusCode::CREATED)
        });
    let patch = warp::path::end()
        .and(warp::patch())
        .and(warp::body::json())
        .and(handle.clone())
        .then(async |request, h: PrivaxyHandle| {
            empty(h.update_userscript(request).await, StatusCode::OK)
        });
    let delete = warp::path::end()
        .and(warp::delete())
        .and(warp::body::json())
        .and(handle)
        .then(async |request, h: PrivaxyHandle| {
            empty(h.delete_userscript(request).await, StatusCode::NO_CONTENT)
        });
    engine
        .or(refresh)
        .or(body)
        .or(get)
        .or(put)
        .or(post)
        .or(patch)
        .or(delete)
        .boxed()
}
