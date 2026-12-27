use crate::{api, settings::SettingsRoute};
use futures::future::{AbortHandle, Abortable};
use gloo_timers::future::TimeoutFuture;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;
use yew::prelude::*;
use yew_router::prelude::Link;

#[derive(Deserialize, PartialEq)]
struct FilterStatus {
    response_rule_limit: usize,
    disabled_response_modifiers: Vec<String>,
}

/// Subscription refreshes and SIGHUP can change the active engine even when
/// the operator has no settings page open.
#[function_component(FilterLimitWarning)]
pub fn filter_limit_warning() -> Html {
    let status = use_state_eq(|| None::<FilterStatus>);
    {
        let status = status.clone();
        use_effect_with((), move |_| {
            let (handle, registration) = AbortHandle::new_pair();
            spawn_local(async move {
                let poll = async move {
                    loop {
                        match api::get_json("/api/filters/status").await {
                            Ok(current) => status.set(Some(current)),
                            Err(error) => log::error!("Could not load filter status: {error}"),
                        }
                        TimeoutFuture::new(15_000).await;
                    }
                };
                let _ = Abortable::new(poll, registration).await;
            });
            move || handle.abort()
        });
    }
    let Some(status) = status
        .as_ref()
        .filter(|s| !s.disabled_response_modifiers.is_empty())
    else {
        return Html::default();
    };
    let affected = status.disabled_response_modifiers.join(" and ");
    let links = "font-medium underline underline-offset-2 hover:text-amber-700";
    html! {
        <div role="alert" class="mx-auto mt-4 max-w-7xl px-4 sm:px-6 lg:px-8">
            <div class="flex items-start gap-3 rounded-md border border-amber-300 bg-amber-50 p-4 text-sm text-amber-950">
                <svg class="h-5 w-5 shrink-0 text-amber-700" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M12 9v4m0 4h.01M10.3 4.5 2.6 18a2 2 0 0 0 1.7 3h15.4a2 2 0 0 0 1.7-3L13.7 4.5a2 2 0 0 0-3.4 0Z" />
                </svg>
                <div>
                    <p class="font-semibold">{ "Response filter limit exceeded" }</p>
                    <p class="mt-1">
                        {"Privaxy disabled "}<code>{affected}</code>{" for all sites. Reduce the total across "}
                        <Link<SettingsRoute> classes={links} to={SettingsRoute::Filters}>{"filter lists"}</Link<SettingsRoute>>
                        {" and "}
                        <Link<SettingsRoute> classes={links} to={SettingsRoute::CustomFilters}>{"custom filters"}</Link<SettingsRoute>>
                        {format!(" to {} distinct rules or fewer per modifier, including exceptions.", status.response_rule_limit)}
                    </p>
                </div>
            </div>
        </div>
    }
}
