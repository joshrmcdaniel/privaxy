use crate::{api, logs::LogStream};
use gloo_net::http::Request;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;
use web_sys::{HtmlInputElement, HtmlSelectElement, HtmlTextAreaElement};
use yew::prelude::*;
use yew::{html, Component, Context, Html};

/// Selectable log verbosities, matching the backend `logging::LogLevel`
/// (serialized lowercase).
const LOG_LEVELS: [&str; 6] = ["off", "error", "warn", "info", "debug", "trace"];

fn default_log_level() -> String {
    "info".to_string()
}

/// Mirrors the backend `configuration::DebugConfig`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct DebugConfig {
    #[serde(default)]
    pub scriptlet_console_logging: bool,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default)]
    pub log_excluded_domains: Vec<String>,
    #[serde(default)]
    pub log_excluded_messages: Vec<String>,
}

impl Default for DebugConfig {
    fn default() -> Self {
        Self {
            scriptlet_console_logging: false,
            log_level: default_log_level(),
            log_excluded_domains: Vec::new(),
            log_excluded_messages: Vec::new(),
        }
    }
}

pub enum Message {
    Load,
    Loaded(DebugConfig),
    ToggleScriptletLogging(bool),
    SetLogLevel(String),
    SetExcludedDomains(String),
    SetExcludedMessages(String),
    SaveExclusions,
    SaveSucceeded(DebugConfig),
    SaveFailed(String),
}

pub struct DebugSettingsPage {
    config: DebugConfig,
    remote: DebugConfig,
    excluded_domains: String,
    excluded_messages: String,
    logs_generation: u64,
    loaded: bool,
    saving: bool,
    saved: bool,
    error: Option<String>,
}

impl Component for DebugSettingsPage {
    type Message = Message;
    type Properties = ();

    fn create(ctx: &Context<Self>) -> Self {
        ctx.link().send_message(Message::Load);

        Self {
            config: DebugConfig::default(),
            remote: DebugConfig::default(),
            excluded_domains: String::new(),
            excluded_messages: String::new(),
            logs_generation: 0,
            loaded: false,
            saving: false,
            saved: false,
            error: None,
        }
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        match msg {
            Message::Load => {
                self.error = None;
                let link = ctx.link().clone();
                spawn_local(async move {
                    link.send_message(match api::get_json("/api/settings/debug").await {
                        Ok(config) => Message::Loaded(config),
                        Err(error) => {
                            Message::SaveFailed(format!("Could not load debug settings: {error}"))
                        }
                    });
                });
                true
            }
            Message::Loaded(config) => {
                self.excluded_domains = config.log_excluded_domains.join("\n");
                self.excluded_messages = config.log_excluded_messages.join("\n");
                self.remote = config.clone();
                self.config = config;
                self.loaded = true;
                true
            }
            Message::ToggleScriptletLogging(value) => {
                if self.saving || !self.loaded {
                    return false;
                }
                // Optimistically reflect the new value, then persist. The PUT
                // triggers a backend reload, so it takes effect on newly served
                // pages.
                self.config.scriptlet_console_logging = value;
                self.persist(ctx);
                true
            }
            Message::SetLogLevel(level) => {
                if self.saving || !self.loaded {
                    return false;
                }
                // The backend applies the level live (no reload needed) on the
                // PUT; we persist it so it survives restarts.
                self.config.log_level = level;
                self.persist(ctx);
                true
            }
            Message::SetExcludedDomains(value) => {
                self.excluded_domains = value;
                self.saved = false;
                true
            }
            Message::SetExcludedMessages(value) => {
                self.excluded_messages = value;
                self.saved = false;
                true
            }
            Message::SaveExclusions => {
                if self.saving || !self.loaded || !self.exclusions_changed() {
                    return false;
                }
                self.config.log_excluded_domains = exclusion_lines(&self.excluded_domains);
                self.config.log_excluded_messages = exclusion_lines(&self.excluded_messages);
                self.persist(ctx);
                true
            }
            Message::SaveSucceeded(config) => {
                if self.remote.log_excluded_domains != config.log_excluded_domains
                    || self.remote.log_excluded_messages != config.log_excluded_messages
                {
                    // Replay the filtered server backlog so previously visible
                    // matches disappear after saving the exclusions.
                    self.logs_generation += 1;
                }
                self.remote = config.clone();
                self.config = config;
                self.saving = false;
                self.saved = !self.exclusions_changed();
                self.error = None;
                true
            }
            Message::SaveFailed(message) => {
                self.config = self.remote.clone();
                self.saving = false;
                self.saved = false;
                self.error = Some(message);
                true
            }
        }
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        if !self.loaded {
            return html! {
                if let Some(error) = &self.error {
                    <p role="alert" class="text-sm text-red-700">{error}</p>
                    <button type="button" class="mt-2 text-blue-600 underline" onclick={ctx.link().callback(|_| Message::Load)}>{"Retry loading debug settings"}</button>
                } else { <p role="status">{"Loading..."}</p> }
            };
        }

        let on_toggle = ctx.link().callback(|e: MouseEvent| {
            let input: HtmlInputElement = e.target_unchecked_into();
            Message::ToggleScriptletLogging(input.checked())
        });

        let status = if self.saving {
            html! { <span class="text-sm text-gray-400 ml-2">{"Saving..."}</span> }
        } else if self.saved {
            html! { <span class="text-sm text-green-600 ml-2">{"Saved"}</span> }
        } else {
            html! {}
        };

        let on_level_change = ctx.link().callback(|e: Event| {
            let select: HtmlSelectElement = e.target_unchecked_into();
            Message::SetLogLevel(select.value())
        });
        let current_level = self.config.log_level.clone();

        html! {
            <>
                <div class="pt-1.5 mb-4">
                    <h1 class="text-2xl font-bold text-gray-900">{ "Debug" }</h1>
                </div>

                if let Some(error) = &self.error { <p role="alert" class="mb-4 text-sm text-red-700">{error}</p> }
                <fieldset class="mb-8" style="width: 100%;">
                    <legend class="text-lg font-medium text-gray-900">{ "Scriptlet diagnostics" }</legend>
                    <div class="mt-4 border-t border-b border-gray-200 divide-y divide-gray-200">
                        <div class="settings-field">
                            <div class="settings-field-row">
                                <div class="settings-field-label">
                                    { "Log scriptlet errors to console" }
                                </div>
                                <div class="settings-field-control">
                                    <input
                                        aria-label="Log scriptlet errors to console" checked={self.config.scriptlet_console_logging}
                                        onclick={on_toggle}
                                        disabled={self.saving}
                                        type="checkbox"
                                        class="focus:ring-blue-500 h-4 w-4 text-blue-600 border-gray-300 rounded-sm"
                                    />
                                    { status.clone() }
                                </div>
                            </div>
                            <div class="settings-field-help">
                                <p class="text-gray-400 text-sm">
                                    { "Surface errors thrown by injected uBO scriptlets in the page's developer console as " }
                                    <span class="font-mono bg-gray-100 px-1">{ "[privaxy scriptlet]" }</span>
                                    { " entries, instead of silently swallowing them. Noisy and reveals that Privaxy is intercepting the page \u{2014} leave off unless troubleshooting." }
                                </p>
                            </div>
                        </div>
                    </div>
                </fieldset>

                <fieldset class="mb-8" style="width: 100%;">
                    <legend class="text-lg font-medium text-gray-900">{ "Logging" }</legend>
                    <div class="mt-4 border-t border-b border-gray-200 divide-y divide-gray-200">
                        <div class="settings-field">
                            <div class="settings-field-row">
                                <div class="settings-field-label">
                                    { "Log level" }
                                </div>
                                <div class="settings-field-control">
                                    <select
                                        aria-label="Log level" onchange={on_level_change}
                                        disabled={self.saving}
                                        class="block pl-3 pr-8 py-1.5 text-sm border-gray-300 rounded-md focus:ring-blue-500 focus:border-blue-500">
                                        { for LOG_LEVELS.iter().map(|level| html! {
                                            <option value={*level} selected={current_level == *level}>
                                                { level.to_uppercase() }
                                            </option>
                                        }) }
                                    </select>
                                    { status.clone() }
                                </div>
                            </div>
                            <div class="settings-field-help">
                                <p class="text-gray-400 text-sm">
                                    { "Verbosity of Privaxy's own logs, applied immediately and persisted. Dependency logs stay governed by the " }
                                    <span class="font-mono bg-gray-100 px-1">{ "RUST_LOG" }</span>
                                    { " environment variable." }
                                </p>
                            </div>
                        </div>
                        <div class="settings-field">
                            <label for="log-excluded-domains" class="block text-sm font-medium text-gray-700 mb-2">{"Ignore domains in logs"}</label>
                            <textarea
                                id="log-excluded-domains"
                                rows="3"
                                value={self.excluded_domains.clone()}
                                oninput={ctx.link().callback(|e: InputEvent| Message::SetExcludedDomains(e.target_unchecked_into::<HtmlTextAreaElement>().value()))}
                                placeholder={"example.com\n*.example.com"}
                                class="w-full rounded-md border-gray-300 text-sm font-mono"
                            />
                            <p class="mt-2 text-sm text-gray-500">{"One hostname pattern per line, without a scheme, port, or path. Matches hostnames mentioned in log messages, ignoring case. Use example.com for that host and *.example.com for its subdomains; * and ? are wildcards."}</p>
                        </div>
                        <div class="settings-field">
                            <label for="log-excluded-messages" class="block text-sm font-medium text-gray-700 mb-2">{"Ignore messages in logs"}</label>
                            <textarea
                                id="log-excluded-messages"
                                rows="3"
                                value={self.excluded_messages.clone()}
                                oninput={ctx.link().callback(|e: InputEvent| Message::SetExcludedMessages(e.target_unchecked_into::<HtmlTextAreaElement>().value()))}
                                placeholder="HTTP session inside CONNECT"
                                class="w-full rounded-md border-gray-300 text-sm font-mono"
                            />
                            <p class="mt-2 text-sm text-gray-500">{"One piece of message text per line. Any message containing that text is omitted, ignoring case. Text is literal, not a regular expression."}</p>
                        </div>
                    </div>
                    <p class="mt-3 text-sm text-gray-500">{"Exclusions apply to all log levels, including dependency logs, in both server output and Live logs. Saving applies them immediately, removes matching entries from the server's recent log buffer, and keeps the rules across restarts. Proxy filtering and statistics are unchanged; previously written log files are not edited."}</p>
                    <div class="mt-4 flex items-center gap-3">
                        <button type="button" disabled={self.saving || !self.exclusions_changed()} onclick={ctx.link().callback(|_| Message::SaveExclusions)} class="px-4 py-2 rounded-md bg-blue-600 text-white text-sm disabled:opacity-50">{"Save log exclusions"}</button>
                        { status }
                    </div>
                </fieldset>

                <LogStream key={self.logs_generation.to_string()} />
            </>
        }
    }
}

impl DebugSettingsPage {
    fn exclusions_changed(&self) -> bool {
        exclusion_lines(&self.excluded_domains) != self.remote.log_excluded_domains
            || exclusion_lines(&self.excluded_messages) != self.remote.log_excluded_messages
    }

    /// Persists the current config to the backend, reflecting save state via
    /// `SaveSucceeded`/`SaveFailed` messages.
    fn persist(&mut self, ctx: &Context<Self>) {
        self.saving = true;
        self.saved = false;
        self.error = None;

        let config = self.config.clone();
        let link = ctx.link().clone();
        spawn_local(async move {
            match api::send_json(Request::put("/api/settings/debug"), &config).await {
                Ok(()) => {
                    link.send_message(Message::SaveSucceeded(config));
                }
                Err(err) => {
                    link.send_message(Message::SaveFailed(format!("Failed to save: {err}")))
                }
            }
        });
    }
}

fn exclusion_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}
