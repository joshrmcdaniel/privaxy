use super::{empty, json, with_handle};
use crate::PrivaxyHandle;
use warp::{filters::BoxedFilter, http::StatusCode, Filter, Reply};

pub(super) fn create_routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    let handle = with_handle(handle);
    let get = warp::get()
        .and(warp::path::end())
        .and(handle.clone())
        .then(async |h: PrivaxyHandle| json(h.network_settings().await));
    let put = warp::put()
        .and(warp::path::end())
        .and(warp::body::json())
        .and(handle)
        .then(async |settings, h: PrivaxyHandle| {
            // Existing clients receive 500 for invalid network settings.
            match h.set_network_settings(settings).await {
                Err(crate::ManagementError::Invalid(message)) => {
                    super::json_status(StatusCode::INTERNAL_SERVER_ERROR, &message).into_response()
                }
                result => empty(result, StatusCode::NO_CONTENT),
            }
        });
    get.or(put).boxed()
}
