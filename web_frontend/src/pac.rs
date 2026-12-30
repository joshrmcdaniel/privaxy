use crate::save_button;
use crate::{api, failure_banner, success_banner, ApiError};
use gloo_net::http::Request;
use privaxy_types::settings::{PacServeMode, PacSettings, UpdatePacRequest};
use std::collections::BTreeMap;
use wasm_bindgen_futures::spawn_local;
use web_sys::{HtmlInputElement, HtmlTextAreaElement};
use yew::{html, Component, Context, Html, InputEvent, TargetCast};

const PAC_RESOURCE_URL: &str = "/api/settings/pac";

/// A saved empty string looks like an absent value. Keep the distinction
/// until the operator edits the field or explicitly removes the entry.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PacText {
    EmptyEntry,
    Text(String),
}

impl PacText {
    fn lines(values: &[String]) -> Self {
        match values {
            [value] if value.is_empty() => Self::EmptyEntry,
            _ => Self::Text(values.join("\n")),
        }
    }

    fn value(&self) -> &str {
        match self {
            Self::EmptyEntry => "",
            Self::Text(value) => value,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PacFormState {
    enabled: bool,
    serve_mode: PacServeMode,
    proxy_host: PacText,
    direct_ips: PacText,
    direct_cidrs: String,
    direct_fqdns: PacText,
    cidrs_error: Option<String>,
}

// Keep the original values alongside their display text. A toggle must not
// trim, split or discard a malformed rule that the operator has not edited.
struct SavedPac {
    settings: PacSettings,
    form: PacFormState,
}

impl PacFormState {
    fn from_settings(settings: &PacSettings) -> Self {
        let direct_cidrs = settings
            .pac_direct_cidrs
            .iter()
            .map(|(subnet, netmask)| format!("{subnet} {netmask}"))
            .collect::<Vec<_>>()
            .join("\n");
        Self {
            enabled: settings.pac_enabled,
            serve_mode: settings.pac_serve_mode.unwrap_or_default(),
            proxy_host: PacText::lines(settings.pac_proxy_host.as_slice()),
            direct_ips: PacText::lines(&settings.pac_direct_ips),
            direct_cidrs,
            direct_fqdns: PacText::lines(&settings.pac_direct_fqdns),
            cidrs_error: None,
        }
    }

    fn parse_lines(value: &str) -> Vec<String> {
        value
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect()
    }

    fn parse_cidrs(value: &str) -> Result<BTreeMap<String, String>, String> {
        let mut map = BTreeMap::new();
        for (idx, line) in value.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (subnet, netmask) = if let Some((s, n)) = trimmed.split_once('/') {
                (s.trim(), n.trim())
            } else {
                let mut parts = trimmed.split_whitespace();
                let s = parts.next().unwrap_or("");
                let n = parts.next().unwrap_or("");
                if parts.next().is_some() {
                    return Err(format!(
                        "Line {}: expected 'subnet netmask' or 'subnet/netmask'",
                        idx + 1
                    ));
                }
                (s, n)
            };
            if subnet.is_empty() || netmask.is_empty() {
                return Err(format!(
                    "Line {}: expected 'subnet netmask' or 'subnet/netmask'",
                    idx + 1
                ));
            }
            map.insert(subnet.to_string(), netmask.to_string());
        }
        Ok(map)
    }

    fn to_settings(&self, saved: &SavedPac) -> Result<PacSettings, String> {
        let mut settings = PacSettings {
            pac_enabled: self.enabled,
            // Preserve listener selection and access rules configured outside the browser.
            pac_serve_mode: None,
            pac_host_aliases: None,
            pac_allowed_clients: None,
            ..saved.settings.clone()
        };
        if self.proxy_host != saved.form.proxy_host {
            let host = self.proxy_host.value().trim();
            settings.pac_proxy_host = (!host.is_empty()).then(|| host.to_owned());
        }
        if self.direct_ips != saved.form.direct_ips {
            settings.pac_direct_ips = Self::parse_lines(self.direct_ips.value());
        }
        if self.direct_cidrs != saved.form.direct_cidrs {
            settings.pac_direct_cidrs = Self::parse_cidrs(&self.direct_cidrs)?;
        }
        if self.direct_fqdns != saved.form.direct_fqdns {
            settings.pac_direct_fqdns = Self::parse_lines(self.direct_fqdns.value());
        }
        Ok(settings)
    }
}

pub enum Message {
    Load,
    LoadSuccess(PacSettings),
    LoadFailed(String),
    UpdateEnabled(bool),
    UpdateProxyHost(String),
    UpdateDirectIps(String),
    UpdateDirectCidrs(String),
    UpdateDirectFqdns(String),
    Save,
    SaveSuccess,
    SaveConflict,
    SaveFailed(ApiError),
    AcknowledgeSuccess,
    AcknowledgeError,
}

pub struct PacSettingsPage {
    form: Option<PacFormState>,
    remote: Option<SavedPac>,
    loading: bool,
    saving: bool,
    conflict: bool,
    load_error: Option<String>,
    show_success: bool,
    show_error: bool,
    err_msg: String,
}

impl PacSettingsPage {
    fn config_has_changed(&self) -> bool {
        match (&self.form, &self.remote) {
            (Some(form), Some(remote)) => *form != remote.form,
            _ => false,
        }
    }

    fn validate(&self) -> bool {
        match &self.form {
            Some(form) => form.cidrs_error.is_none(),
            None => false,
        }
    }
}

impl Component for PacSettingsPage {
    type Message = Message;
    type Properties = ();

    fn create(ctx: &Context<Self>) -> Self {
        ctx.link().send_message(Message::Load);
        Self {
            form: None,
            remote: None,
            loading: true,
            saving: false,
            conflict: false,
            load_error: None,
            show_success: false,
            show_error: false,
            err_msg: String::new(),
        }
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        match msg {
            Message::Load => {
                self.loading = true;
                self.load_error = None;
                let link = ctx.link().clone();
                spawn_local(async move {
                    link.send_message(match api::get_json(PAC_RESOURCE_URL).await {
                        Ok(settings) => Message::LoadSuccess(settings),
                        Err(error) => Message::LoadFailed(error),
                    });
                });
            }
            Message::LoadFailed(error) => {
                self.loading = false;
                self.load_error = Some(error);
            }
            Message::LoadSuccess(settings) => {
                let form = PacFormState::from_settings(&settings);
                self.form = Some(form.clone());
                self.remote = Some(SavedPac { settings, form });
                self.loading = false;
                self.conflict = false;
                self.show_error = false;
                self.load_error = None;
            }
            Message::UpdateEnabled(value) => {
                if let Some(form) = self.form.as_mut() {
                    form.enabled = value;
                }
            }
            Message::UpdateProxyHost(value) => {
                if let Some(form) = self.form.as_mut() {
                    form.proxy_host = PacText::Text(value);
                }
            }
            Message::UpdateDirectIps(value) => {
                if let Some(form) = self.form.as_mut() {
                    form.direct_ips = PacText::Text(value);
                }
            }
            Message::UpdateDirectCidrs(value) => {
                if let Some(form) = self.form.as_mut() {
                    form.cidrs_error = match &self.remote {
                        Some(saved) if saved.form.direct_cidrs == value => None,
                        _ => PacFormState::parse_cidrs(&value).err(),
                    };
                    form.direct_cidrs = value;
                }
            }
            Message::UpdateDirectFqdns(value) => {
                if let Some(form) = self.form.as_mut() {
                    form.direct_fqdns = PacText::Text(value);
                }
            }
            Message::Save => {
                if self.saving || self.conflict || !self.config_has_changed() || !self.validate() {
                    return false;
                }
                let (Some(form), Some(saved)) = (&self.form, &self.remote) else {
                    return false;
                };
                let settings = match form.to_settings(saved) {
                    Ok(settings) => settings,
                    Err(err) => {
                        ctx.link()
                            .send_message(Message::SaveFailed(ApiError { error: err }));
                        return true;
                    }
                };
                let update = UpdatePacRequest {
                    settings,
                    expected: Some(Box::new(saved.settings.clone())),
                };
                self.saving = true;
                self.show_success = false;
                self.show_error = false;
                let link = ctx.link().clone();
                spawn_local(async move {
                    let body = match serde_json::to_string(&update) {
                        Ok(body) => body,
                        Err(err) => {
                            link.send_message(Message::SaveFailed(ApiError {
                                error: format!("{err:?}"),
                            }));
                            return;
                        }
                    };
                    let request = Request::put(PAC_RESOURCE_URL)
                        .header("Content-Type", "application/json")
                        .body(body)
                        .unwrap();
                    match request.send().await {
                        Ok(response) if response.ok() => {
                            // The server compared the entire snapshot before
                            // saving and kept the three omitted policy fields.
                            let saved = update.expected.unwrap();
                            link.send_message(Message::LoadSuccess(PacSettings {
                                pac_serve_mode: saved.pac_serve_mode,
                                pac_allowed_clients: saved.pac_allowed_clients,
                                pac_host_aliases: saved.pac_host_aliases,
                                ..update.settings
                            }));
                            link.send_message(Message::SaveSuccess);
                        }
                        Ok(response) if response.status() == 409 => {
                            link.send_message(Message::SaveConflict);
                        }
                        Ok(response) => {
                            let err = response.json::<ApiError>().await.unwrap_or(ApiError {
                                error: format!("HTTP {}", response.status()),
                            });
                            link.send_message(Message::SaveFailed(err));
                        }
                        Err(err) => {
                            link.send_message(Message::SaveFailed(ApiError {
                                error: format!("{err:?}"),
                            }));
                        }
                    }
                });
            }
            Message::SaveSuccess => {
                self.saving = false;
                self.show_success = true;
                self.show_error = false;
                self.err_msg = String::new();
            }
            Message::SaveConflict => {
                self.saving = false;
                self.conflict = true;
            }
            Message::SaveFailed(err) => {
                self.saving = false;
                self.show_success = false;
                self.show_error = true;
                self.err_msg = err.error;
            }
            Message::AcknowledgeSuccess => {
                self.show_success = false;
            }
            Message::AcknowledgeError => {
                self.show_error = false;
            }
        }
        true
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let title = html! {
            <div class="pt-1.5 mb-4">
                <h1 class="text-2xl font-bold text-gray-900">{ "PAC" }</h1>
            </div>
        };
        let description = html! {
            <div class="text-gray-600">
                <p>
                    {"When enabled, Privaxy serves a Proxy Auto-Config script at "}
                    <span class="font-mono bg-gray-100">{"/proxy.pac"}</span>
                    {". Point your browser or system at that URL to route traffic through Privaxy, with the optional bypass rules below."}
                </p>
                <p class="mt-2">
                    {"Inclusion-only mode under Inclusions & exclusions also applies here: unlisted and excluded hosts go directly. These bypass rules take precedence over inclusions."}
                </p>
            </div>
        };

        let success_banner = if self.show_success {
            success_banner!(true, ctx.link().callback(|_| Message::AcknowledgeSuccess))
        } else {
            html! {}
        };
        let failure_banner = if self.show_error {
            failure_banner!(
                true,
                ctx.link().callback(|_| Message::AcknowledgeError),
                self.err_msg.clone()
            )
        } else {
            html! {}
        };

        if self.loading || self.form.is_none() {
            return html! {
                <>
                    { title }
                    { description }
                    if let Some(error) = &self.load_error {
                        <p role="alert" class="mt-6 text-sm text-red-700">{format!("Could not load PAC settings: {error}")}</p>
                        <button type="button" class="mt-2 text-blue-600 underline" onclick={ctx.link().callback(|_| Message::Load)}>{"Retry loading PAC settings"}</button>
                    } else {
                        <div role="status" class="mt-6 text-gray-500">{"Loading..."}</div>
                    }
                </>
            };
        }
        let form = self.form.as_ref().unwrap();

        let on_enabled = ctx.link().callback(|e: web_sys::MouseEvent| {
            let input = e.target_unchecked_into::<HtmlInputElement>();
            Message::UpdateEnabled(input.checked())
        });
        let on_proxy_host = ctx.link().callback(|e: InputEvent| {
            let input = e.target_unchecked_into::<HtmlInputElement>();
            Message::UpdateProxyHost(input.value())
        });
        let on_ips = ctx.link().callback(|e: InputEvent| {
            let input = e.target_unchecked_into::<HtmlTextAreaElement>();
            Message::UpdateDirectIps(input.value())
        });
        let on_cidrs = ctx.link().callback(|e: InputEvent| {
            let input = e.target_unchecked_into::<HtmlTextAreaElement>();
            Message::UpdateDirectCidrs(input.value())
        });
        let on_fqdns = ctx.link().callback(|e: InputEvent| {
            let input = e.target_unchecked_into::<HtmlTextAreaElement>();
            Message::UpdateDirectFqdns(input.value())
        });

        let save_state = if self.saving {
            save_button::SaveButtonState::Loading
        } else if !self.conflict && self.config_has_changed() && self.validate() {
            save_button::SaveButtonState::Enabled
        } else {
            save_button::SaveButtonState::Disabled
        };
        let on_save = ctx.link().callback(|_| Message::Save);

        html! {
            <>
                { title }
                { description }
                { success_banner }
                { failure_banner }
                if self.conflict {
                    <div role="alert" class="my-4 text-sm text-amber-900">
                        <p>{"PAC settings changed elsewhere. Your draft was not saved."}</p>
                        if let Some(error) = &self.load_error {
                            <p>{format!("Could not reload PAC settings: {error}")}</p>
                        }
                        <button type="button" class="mt-2 text-blue-600 underline"
                            onclick={ctx.link().callback(|_| Message::Load)}>
                            {"Discard draft and reload PAC settings"}
                        </button>
                    </div>
                }

                <fieldset disabled={self.saving} class="mt-6">
                    <div class="border-t border-b border-gray-200 divide-y divide-gray-200">
                        <div class="py-4 settings-field-row">
                            <div class="settings-field-label">{"Serve proxy.pac"}</div>
                            <div class="settings-field-control">
                                <input aria-label="Serve proxy.pac" type="checkbox" checked={form.enabled} onclick={on_enabled}
                                    class="focus:ring-blue-500 h-4 w-4 text-blue-600 border-gray-300 rounded-sm" />
                                <p class="text-gray-400 text-sm mt-1">
                                    {match form.serve_mode {
                                        PacServeMode::Web => "Serve /proxy.pac and /wpad.dat on the web port without authentication.",
                                        PacServeMode::Proxy => "Serve /proxy.pac and /wpad.dat over HTTP on the proxy port for allowed clients.",
                                    }}
                                </p>
                            </div>
                        </div>
                        <div class="py-4 settings-field-row">
                            <div class="settings-field-label">{"Advertised proxy host"}</div>
                            <div class="settings-field-control">
                                <input aria-label="Advertised proxy host" type="text" value={form.proxy_host.value().to_owned()} oninput={on_proxy_host}
                                    placeholder="e.g. 192.168.1.10:8100"
                                    class="shadow-sm appearance-none border rounded-sm w-full py-2 px-3 text-gray-700 leading-tight focus:outline-hidden focus:shadow-outline" />
                                if form.proxy_host == PacText::EmptyEntry {
                                    <button type="button" class="mt-1 text-sm text-blue-600 underline"
                                        onclick={ctx.link().callback(|_| Message::UpdateProxyHost(String::new()))}>
                                        {"Remove empty proxy host"}
                                    </button>
                                }
                                <p class="text-gray-400 text-sm mt-1">
                                    {"Use host:port. A wildcard bind address requires an explicit destination."}
                                </p>
                            </div>
                        </div>
                    </div>
                </fieldset>

                <fieldset disabled={self.saving} class="mt-6">
                    <legend class="text-lg font-medium text-gray-900">{"Direct (bypass) rules"}</legend>
                    <p class="text-gray-500 text-sm mt-1">
                        {"Hosts matching any rule below are returned to clients as DIRECT instead of PROXY. One entry per line."}
                    </p>
                    <div class="mt-3">
                        <label class="block text-sm font-medium text-gray-700">
                            {"Local IPs (matched against myIpAddress())"}
                        </label>
                        <textarea
                            rows="4" value={form.direct_ips.value().to_owned()} oninput={on_ips}
                            placeholder="10.0.0.5"
                            class="mt-1 shadow-xs focus:ring-blue-500 focus:border-blue-500 block w-full sm:text-sm border-gray-300 rounded-md" />
                        if form.direct_ips == PacText::EmptyEntry {
                            <button type="button" class="mt-1 text-sm text-blue-600 underline"
                                onclick={ctx.link().callback(|_| Message::UpdateDirectIps(String::new()))}>
                                {"Remove empty IP entry"}
                            </button>
                        }
                    </div>
                    <div class="mt-4">
                        <label class="block text-sm font-medium text-gray-700">
                            {"IP subnets (subnet netmask, or subnet/netmask, per line)"}
                        </label>
                        <textarea
                            rows="4" value={form.direct_cidrs.clone()} oninput={on_cidrs}
                            placeholder="10.0.0.0 255.0.0.0"
                            class="mt-1 shadow-xs focus:ring-blue-500 focus:border-blue-500 block w-full sm:text-sm border-gray-300 rounded-md" />
                        if let Some(err) = &form.cidrs_error {
                            <p class="text-red-500 text-xs italic mt-1">{err}</p>
                        }
                    </div>
                    <div class="mt-4">
                        <label class="block text-sm font-medium text-gray-700">
                            {"Bypass domains"}
                        </label>
                        <p class="text-sm text-gray-500 mt-1">
                            {"Use example.com for the domain and its subdomains. Use *.example.com or .example.com for subdomains only."}
                        </p>
                        <textarea
                            aria-label="Bypass domains" rows="4" value={form.direct_fqdns.value().to_owned()} oninput={on_fqdns}
                            placeholder="example.com"
                            class="mt-1 shadow-xs focus:ring-blue-500 focus:border-blue-500 block w-full sm:text-sm border-gray-300 rounded-md" />
                        if form.direct_fqdns == PacText::EmptyEntry {
                            <button type="button" class="mt-1 text-sm text-blue-600 underline"
                                onclick={ctx.link().callback(|_| Message::UpdateDirectFqdns(String::new()))}>
                                {"Remove empty domain entry"}
                            </button>
                        }
                    </div>
                </fieldset>

                <save_button::SaveButton state={save_state} onclick={on_save} />
            </>
        }
    }
}
