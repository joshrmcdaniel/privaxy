use super::{error, json_status, with_handle};
use crate::PrivaxyHandle;
use warp::{filters::BoxedFilter, http::StatusCode, Filter, Reply};

pub(super) fn create_routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    let handle = with_handle(handle);
    let get = warp::path::end().and(warp::get()).and(handle.clone()).then(
        async |h: PrivaxyHandle| match h.ca_certificate().await {
            Ok(pem) => warp::http::Response::builder()
                .header(
                    http::header::CONTENT_DISPOSITION,
                    "attachment; filename=privaxy-ca-certificate.pem;",
                )
                .header(http::header::CONTENT_TYPE, "application/x-pem-file")
                .body(pem)
                .into_response(),
            Err(err) => error(err),
        },
    );
    // The legacy PUT validates the pair but does not install it. Keep the
    // observed contract until CA rotation is implemented and tested separately.
    let put = warp::path::end()
        .and(warp::put())
        .and(warp::body::json())
        .and(handle.clone())
        .then(
            async |body, h: PrivaxyHandle| match h.validate_ca(body).await {
                Ok(()) => StatusCode::NO_CONTENT.into_response(),
                Err(err) => {
                    json_status(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string()).into_response()
                }
            },
        );
    let validate = warp::path!("validate")
        .and(warp::post())
        .and(warp::body::json())
        .and(handle)
        .then(
            async |body, h: PrivaxyHandle| match h.validate_ca(body).await {
                Ok(()) => StatusCode::NO_CONTENT.into_response(),
                Err(err) => json_status(StatusCode::BAD_REQUEST, &err.to_string()).into_response(),
            },
        );
    get.or(put).or(validate).boxed()
}
