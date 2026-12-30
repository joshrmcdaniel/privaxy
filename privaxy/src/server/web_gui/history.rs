use super::{empty, error, events, json, with_handle};
use crate::PrivaxyHandle;
use privaxy_types::statistics::HistoryQuery;
use warp::{filters::BoxedFilter, http::StatusCode, ws::Ws, Filter, Reply};

pub(super) fn settings_routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    let handle = with_handle(handle);
    let get = warp::get()
        .and(warp::path::end())
        .and(handle.clone())
        .then(async |h: PrivaxyHandle| json(h.statistics_settings().await));
    let put = warp::put()
        .and(warp::path::end())
        .and(warp::body::content_length_limit(512 * 1024))
        .and(warp::body::json())
        .and(handle)
        .then(async |settings, h: PrivaxyHandle| json(h.set_statistics_settings(settings).await));
    get.or(put).boxed()
}

pub(super) fn routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    let handle = with_handle(handle);
    let live = warp::path!("live")
        .and(warp::ws())
        .and(warp::query::<HistoryQuery>())
        .and(handle.clone())
        .map(
            |ws: Ws, query, h: PrivaxyHandle| match h.watch_history(query) {
                Ok(updates) => ws
                    .on_upgrade(move |socket| events::send_with_pings(socket, updates))
                    .into_response(),
                Err(err) => error(err),
            },
        );
    let get = warp::get()
        .and(warp::path::end())
        .and(warp::query::<HistoryQuery>())
        .and(handle.clone())
        .then(async |query, h: PrivaxyHandle| json(h.history(query).await));
    let delete = warp::delete()
        .and(warp::path::end())
        .and(handle)
        .then(async |h: PrivaxyHandle| empty(h.clear_history().await, StatusCode::NO_CONTENT));
    live.or(get).or(delete).boxed()
}
