use super::{empty, error, json, json_status, with_handle};
use crate::PrivaxyHandle;
use warp::{filters::BoxedFilter, Filter, Reply};

mod ca_certificate;
mod debug;
mod network;
mod pac;

pub(super) fn create_routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    warp::path("network")
        .and(network::create_routes(handle.clone()))
        .or(warp::path("ca-certificate").and(ca_certificate::create_routes(handle.clone())))
        .or(warp::path("pac").and(pac::create_routes(handle.clone())))
        .or(warp::path("debug").and(debug::create_routes(handle)))
        .boxed()
}
