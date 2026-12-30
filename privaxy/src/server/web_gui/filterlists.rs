use super::{json, with_handle};
use crate::PrivaxyHandle;
use warp::{filters::BoxedFilter, Filter, Reply};

pub(super) fn create_routes(handle: PrivaxyHandle) -> BoxedFilter<(impl Reply,)> {
    let handle = with_handle(handle);
    warp::path!("list" / u32)
        .and(warp::get())
        .and(handle.clone())
        .then(async |id, h: PrivaxyHandle| json(h.catalog_filter(id).await))
        .or(warp::path!("list")
            .and(warp::get())
            .and(handle.clone())
            .then(async |h: PrivaxyHandle| json(h.catalog_filters().await)))
        .or(warp::path!("syntaxes")
            .and(warp::get())
            .and(handle.clone())
            .then(async |h: PrivaxyHandle| json(h.catalog_syntaxes().await)))
        .or(warp::path!("languages")
            .and(warp::get())
            .and(handle.clone())
            .then(async |h: PrivaxyHandle| json(h.catalog_languages().await)))
        .or(warp::path!("tags")
            .and(warp::get())
            .and(handle.clone())
            .then(async |h: PrivaxyHandle| json(h.catalog_tags().await)))
        .or(warp::path!("licenses")
            .and(warp::get())
            .and(handle)
            .then(async |h: PrivaxyHandle| json(h.catalog_licenses().await)))
        .boxed()
}
