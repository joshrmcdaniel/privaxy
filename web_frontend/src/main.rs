use gloo_net::http::Request;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;
use yew::functional::*;
use yew::prelude::*;
use yew_router::prelude::*;

mod account;
mod api;
mod auth;
mod blocking_enabled;
mod button;
mod dashboard;
mod debug;
mod exclude;
mod exclusions_page;
mod filter_edit;
mod filter_failures;
mod filter_status;
mod filterlists;
mod filters;
mod footer;
mod general;
mod history;
mod inclusions;
mod live_stream;
mod logs;
mod pac;
mod requests;
mod save_button;
mod settings;
mod settings_textarea;
mod statistics_settings;
mod submit_banner;
mod tls_failures;
mod userscript_edit;
mod userscripts;

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct ApiError {
    error: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Routable)]
enum Route {
    #[at("/")]
    Dashboard,
    #[at("/requests")]
    Requests,
    #[at("/history")]
    History,
    #[at("/settings/:s")]
    Settings,
    #[at("/exclude")]
    Exclude,
    #[not_found]
    #[at("/404")]
    NotFound,
}

#[function_component(NotFound)]
fn not_found() -> Html {
    html! {
        <div class="bg-white min-h-full px-4 py-16 sm:px-6 sm:py-24 md:grid md:place-items-center lg:px-8">
        <div class="max-w-max mx-auto">
            <main class="sm:flex">
                <p class="text-4xl font-extrabold text-blue-600 sm:text-5xl">{"404"}</p>
                <div class="sm:ml-6">
                    <div class="sm:border-l sm:border-gray-200 sm:pl-6">
                        <h1 class="text-4xl font-extrabold text-gray-900 tracking-tight sm:text-5xl">{"Page not
                            found"}</h1>
                        <p class="mt-1 text-base text-gray-500">{"Please check the URL in the address bar and try
                            again."}</p>
                    </div>
                </div>
            </main>
        </div>
    </div>
     }
}

#[function_component(HistoryRedirect)]
fn history_redirect() -> Html {
    let navigator = use_navigator().unwrap();
    use_effect_with((), move |_| {
        // Replace the old URL so Back does not revisit the redirect.
        navigator.replace(&Route::Dashboard);
        || ()
    });
    Html::default()
}

fn switch(route: Route) -> Html {
    fn get_classes(current_route: Route, for_route_link: Route) -> Classes {
        if current_route == for_route_link {
            classes!(
                "bg-gray-900",
                "text-white",
                "px-3",
                "py-2",
                "rounded-md",
                "text-sm",
                "font-medium"
            )
        } else {
            classes!(
                "text-gray-300",
                "hover:bg-gray-700",
                "hover:text-white",
                "px-3",
                "py-2",
                "rounded-md",
                "text-sm",
                "font-medium"
            )
        }
    }

    let navigation = html! { <>
        <nav class="bg-gray-800">
      <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div class="flex flex-wrap items-center justify-between gap-2 py-3">
            <div class="shrink-0">
              <img class="h-8 w-auto text-white" src="/logo.svg" alt="Logo" />
            </div>
              <div class="order-last flex w-full justify-between sm:order-none sm:ml-4 sm:mr-auto sm:w-auto sm:justify-start sm:space-x-4">
              <Link<Route> classes={ get_classes(route, Route::Dashboard) } to={Route::Dashboard}>{ "Dashboard" }</Link<Route>>
               <Link<Route> classes={ get_classes(route, Route::Requests) } to={Route::Requests}>{ "Requests" }</Link<Route>>
               <Link<settings::SettingsRoute> classes={ get_classes(route, Route::Settings) } to={settings::SettingsRoute::Filters}>{ "Settings" }</Link<settings::SettingsRoute>>
               </div>
          <LogoutButton />
        </div>
      </div>
    </nav>
    <filter_status::FilterLimitWarning />
    </> };

    match route {
        Route::Dashboard => {
            set_title("Dashboard");

            html! { <>{navigation}<div class={"container mt-4 mb-10 mx-auto px-4 sm:px-6 lg:px-8"}> <dashboard::Dashboard /> </div></> }
        }
        Route::Requests => {
            set_title("Requests");
            html! { <>{navigation} <div class={"container mt-4 mb-10 mx-auto px-4 sm:px-6 lg:px-8"}> <requests::Requests /> </div></> }
        }
        Route::Settings => {
            html! {<>{navigation} <div class={"container mt-4 mb-10 mx-auto px-4 sm:px-6 lg:px-8"}> <Switch<settings::SettingsRoute> render={settings::switch_settings} /> </div> </>}
        }
        Route::History => {
            html! { <HistoryRedirect /> }
        }
        Route::Exclude => {
            set_title("Exclude host");
            html! { <>{navigation} <div class={"container mt-4 mb-10 mx-auto px-4 sm:px-6 lg:px-8"}> <exclude::ExcludePage /> </div></> }
        }
        Route::NotFound => {
            set_title("Not Found");
            html! { <>{navigation} <NotFound /></> }
        }
    }
}

#[function_component(App)]
fn app() -> Html {
    html! {
        <auth::AuthGate>
            <div class="min-h-screen flex flex-col">
                <div class="flex-1">
                    <BrowserRouter>
                        <Switch<Route> render={switch} />
                    </BrowserRouter>
                </div>
                <footer::Footer />
            </div>
        </auth::AuthGate>
    }
}

#[function_component(LogoutButton)]
fn logout_button() -> Html {
    let onclick = Callback::from(|_| {
        spawn_local(async move {
            let _ = Request::post("/api/auth/logout").send().await;
            // Force a full reload so AuthGate re-evaluates status from
            // scratch and the user lands on the login screen.
            if let Some(window) = web_sys::window() {
                let _ = window.location().reload();
            }
        });
    });
    html! {
        <button
            onclick={onclick}
            class="text-gray-300 hover:bg-gray-700 hover:text-white px-3 py-2 rounded-md text-sm font-medium"
            type="button">
            { "Sign out" }
        </button>
    }
}

fn set_title(title: &str) {
    gloo_utils::document().set_title(&format!("Privaxy | {}", title));
}

fn main() {
    wasm_logger::init(wasm_logger::Config::default());

    yew::Renderer::<App>::new().render();
}
