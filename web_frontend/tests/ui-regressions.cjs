// Browser regression checks against a built frontend with a deterministic API.
// Install Playwright separately, then run with it on NODE_PATH:
//   NODE_PATH=/path/to/node_modules node web_frontend/tests/ui-regressions.cjs
// Optional: PRIVAXY_UI_DIST, PRIVAXY_UI_BROWSER, PRIVAXY_UI_SCREENSHOTS.
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { chromium } = require('playwright');
const dist = path.resolve(process.env.PRIVAXY_UI_DIST || 'web_frontend/dist');
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
async function eventually(check, message) {
    const deadline = Date.now() + 4000;
    while (Date.now() < deadline) {
        if (await check()) return;
        await delay(40);
    }
    assert.fail(message);
}
const sampleFilter = (title, enabled = true) => ({
    title, enabled, group: 'Ads', file_name: `${title}.txt`,
    url: `https://example.test/${encodeURIComponent(title)}.txt`, is_default: false,
});
const catalog = Array.from({ length: 24 }, (_, i) => ({
    id: i + 1, name: `Catalog list ${String(i + 1).padStart(2, '0')}`,
    description: 'Test filter list', licenseId: 1, syntaxIds: [],
    languageIds: [], tagIds: [], maintainerIds: [],
}));
const statistics = { proxied_requests: 12, blocked_requests: 4, modified_responses: 2, top_blocked_paths: {}, top_clients: {} };
const historyStatus = { active: false, error: null, dropped_events: 0, stored_requests: 0, database_bytes: 0 };
const historySettings = { config: { enabled: false, privacy: 'hide_domains_and_clients', retention_days: 7, max_entries: 100000, excluded_domains: [] }, status: historyStatus };
const historySnapshot = { status: { ...historyStatus, active: true, stored_requests: 12 }, totals: { proxied_requests: 8, blocked_requests: 4, modified_responses: 2 }, hourly: [[Date.now(), { proxied_requests: 8, blocked_requests: 4, modified_responses: 2 }]], top_domains: [['example.test', 12]], top_blocked_domains: [['example.test', 4]], top_clients: [['192.0.2.10', 12]], requests: [{ id: 200, timestamp: Date.now(), domain: 'example.test', client: '192.0.2.10', blocked: true }], next_before: 200 };
const tests = [];
const test = (name, fn) => tests.push({ name, fn });

async function fixture(browser, viewport = { width: 1280, height: 900 }) {
    const context = await browser.newContext({ viewport });
    const page = await context.newPage();
    page.setDefaultTimeout(4000);
    const handlers = new Map();
    const calls = [];
    const sockets = {};
    const errors = [];
    const state = { filters: [sampleFilter('Existing list')], blocking: true, text: '! saved rules', debug: { scriptlet_console_logging: false, log_level: 'info' } };
    page.on('pageerror', error => errors.push(error.message));
    await page.routeWebSocket('**/api/**', async ws => {
        const resource = new URL(ws.url()).pathname;
        (sockets[resource] ||= []).push(ws);
        if (resource === '/api/statistics') ws.send(JSON.stringify(statistics));
        if (resource === '/api/history/live') {
            let closed = false;
            ws.onClose(() => { closed = true; });
            const handler = handlers.get('WS /api/history/live');
            const snapshot = handler ? await handler(ws) : historySnapshot;
            if (!closed) ws.send(JSON.stringify({ type: 'snapshot', snapshot }));
        }
    });
    await page.route('**/*', async route => {
        const request = route.request();
        const resource = new URL(request.url()).pathname;
        const key = `${request.method()} ${resource}`;
        if (resource.startsWith('/api/')) {
            calls.push({ key, body: request.postData() });
            let result;
            if (handlers.has(key)) {
                result = await handlers.get(key)(request);
            } else if (resource === '/api/auth/status') {
                result = { authenticated: true, setup_required: false, username: 'tester' };
            } else if (resource === '/api/auth/api-key') {
                result = { api_key: 'fixture-key' };
            } else if (resource === '/api/version') {
                result = { version: '0.8.1', project_url: 'https://example.test/privaxy' };
            } else if (resource === '/api/updates') {
                result = { current_version: '0.8.1', latest_release: null, update_available: false, checked_at: 0 };
            } else if (resource === '/api/blocking-enabled') {
                if (request.method() === 'PUT') state.blocking = request.postDataJSON();
                result = state.blocking;
            } else if (resource === '/api/filters') {
                if (request.method() === 'POST') state.filters.push(sampleFilter(request.postDataJSON().title));
                if (request.method() === 'PUT') {
                    for (const selection of request.postDataJSON()) {
                        state.filters.find(f => f.file_name === selection.file_name).enabled = selection.enabled;
                    }
                }
                if (request.method() === 'DELETE') state.filters = state.filters.filter(f => f.title !== request.postDataJSON().title);
                result = state.filters;
            } else if (resource === '/api/filterlists/list') {
                result = catalog;
            } else if (/^\/api\/filterlists\/list\/\d+$/.test(resource)) {
                const filter = catalog[Number(resource.split('/').at(-1)) - 1];
                result = { ...filter, viewUrls: [{ segmentNumber: 1, primariness: 1, url: `https://example.test/catalog-${filter.id}.txt` }] };
            } else if (resource.startsWith('/api/filterlists/') || resource === '/api/filters/failures' || resource === '/api/tls-failures') {
                result = [];
            } else if (resource === '/api/custom-filters' || resource === '/api/exclusions') {
                if (request.method() === 'PUT') state.text = request.postDataJSON();
                result = state.text;
            } else if (resource === '/api/exclusions/defaults') {
                result = 'default.example.test';
            } else if (resource === '/api/userscripts') {
                result = { enabled: false, allow_private_network_requests: false, scripts: [] };
            } else if (resource === '/api/inclusions') {
                result = { include_only: false, inclusions: [] };
            } else if (resource === '/api/settings/network') {
                result = { bind_addr: '127.0.0.1', proxy_port: 8100, web_port: 8200, tls: false, doh: { mode: 'block' } };
            } else if (resource === '/api/settings/pac') {
                result = { pac_enabled: false, pac_direct_ips: [], pac_direct_cidrs: {}, pac_direct_fqdns: [] };
            } else if (resource === '/api/settings/debug') {
                if (request.method() === 'PUT') state.debug = request.postDataJSON();
                result = state.debug;
            } else if (resource === '/api/settings/statistics') {
                result = historySettings;
            } else if (resource === '/api/history') {
                result = historySnapshot;
            } else {
                result = { status: 404, json: { error: `No fixture for ${key}` } };
            }
            const wrapped = result && typeof result === 'object' && Number.isInteger(result.status);
            await route.fulfill(wrapped ? (result.body !== undefined ? { status: result.status, body: result.body, contentType: result.contentType || 'text/plain' } : { status: result.status, json: result.json }) : { status: 200, json: result }).catch(() => {});
            return;
        }
        let file = path.resolve(dist, `.${resource}`);
        if (!file.startsWith(`${dist}${path.sep}`)) file = path.join(dist, 'index.html');
        try {
            if (!(await fs.stat(file)).isFile()) file = path.join(dist, 'index.html');
        } catch {
            file = path.join(dist, 'index.html');
        }
        const types = { '.html': 'text/html', '.js': 'text/javascript', '.wasm': 'application/wasm', '.css': 'text/css', '.svg': 'image/svg+xml' };
        await route.fulfill({ body: await fs.readFile(file), contentType: types[path.extname(file)] || 'application/octet-stream' });
    });
    return { page, context, handlers, state, calls, sockets, errors, async go(route) {
        await page.goto(`http://privaxy.test${route}`);
        await page.getByRole('button', { name: 'Sign out' }).waitFor();
    } };
}

const saveButton = page => page.getByRole('button', { name: 'Save changes', exact: true });
const failure = { status: 500, json: { error: 'Disk write failed' } };

test('unchanged text settings have a disabled Save button', async f => {
    await f.go('/settings/custom-filters');
    await eventually(async () => await f.page.locator('textarea').inputValue() === f.state.text, 'rules did not load');
    assert(await saveButton(f.page).isDisabled());
});

test('failed text save keeps the draft and allows retry', async f => {
    f.handlers.set('PUT /api/custom-filters', async () => failure);
    await f.go('/settings/custom-filters');
    await f.page.locator('textarea').fill('||new.example.test^');
    await saveButton(f.page).click();
    await f.page.getByRole('alert').filter({ hasText: 'Disk write failed' }).waitFor();
    assert.equal(await f.page.locator('textarea').inputValue(), '||new.example.test^');
    assert(await saveButton(f.page).isEnabled());
    assert.equal(await f.page.getByText('Changes saved', { exact: true }).count(), 0);
    f.handlers.delete('PUT /api/custom-filters');
    await saveButton(f.page).click();
    await f.page.getByText('Changes saved', { exact: true }).waitFor();
});

test('edits made during a text save remain unsaved', async f => {
    f.handlers.set('PUT /api/custom-filters', async request => {
        await delay(400);
        f.state.text = request.postDataJSON();
        return '';
    });
    await f.go('/settings/custom-filters');
    await f.page.locator('textarea').fill('first draft');
    await saveButton(f.page).click();
    await f.page.getByRole('button', { name: 'Loading...' }).waitFor();
    await f.page.locator('textarea').fill('second draft');
    await eventually(() => saveButton(f.page).isEnabled(), 'new draft was incorrectly marked saved');
    assert.equal(f.state.text, 'first draft');
    assert.equal(await f.page.locator('textarea').inputValue(), 'second draft');
    assert.equal(await f.page.getByText('Changes saved', { exact: true }).count(), 0);
});

for (const [name, resource, route, retry] of [
    ['text settings', '/api/custom-filters', '/settings/custom-filters', 'Retry loading settings'],
    ['filters', '/api/filters', '/settings/filters', 'Retry loading filters'],
    ['network settings', '/api/settings/network', '/settings/general', 'Retry loading network settings'],
    ['PAC settings', '/api/settings/pac', '/settings/pac', 'Retry loading PAC settings'],
    ['debug settings', '/api/settings/debug', '/settings/debug', 'Retry loading debug settings'],
    ['API key', '/api/auth/api-key', '/settings/account', 'Retry loading API key'],
    ['inclusions', '/api/inclusions', '/settings/exclusions', 'Retry loading inclusions'],
]) {
    test(`${name} load errors are visible and retryable`, async f => {
        f.handlers.set(`GET ${resource}`, async () => failure);
        await f.go(route);
        await f.page.getByRole('alert').filter({ hasText: 'Disk write failed' }).waitFor();
        f.handlers.delete(`GET ${resource}`);
        await f.page.getByRole('button', { name: retry }).click();
        await eventually(async () => await f.page.getByRole('alert').count() === 0, 'load did not recover');
    });
}

test('filter labels toggle their checkbox and failed saves stay dirty', async f => {
    f.handlers.set('PUT /api/filters', async () => failure);
    await f.go('/settings/filters');
    await f.page.getByText('Existing list', { exact: true }).click();
    assert.equal(await f.page.locator('input[type=checkbox]').first().isChecked(), false);
    await saveButton(f.page).click();
    await f.page.getByRole('alert').filter({ hasText: 'Disk write failed' }).waitFor();
    assert(await saveButton(f.page).isEnabled());
});

async function addFixtureFilter(page) {
    await page.getByRole('button', { name: 'Add filter', exact: true }).click();
    const dialog = page.locator('.fixed.inset-0');
    await dialog.locator('input').nth(0).fill('New fixture list');
    await dialog.locator('input').nth(1).fill('https://example.test/new.txt');
    await dialog.getByRole('button', { name: 'Save', exact: true }).click();
    await page.getByText('New fixture list', { exact: true }).waitFor();
}

test('a stale filter page sends the selected URL and keeps both rows on conflict', async f => {
    // The failure poll can learn of a conflict before the page reloads its list.
    const failures = ['First', 'Second'].map(title => ({
        ...sampleFilter(title), file_name: 'shared.txt', last_error: 'Duplicate filter filename in configuration',
        last_seen: '12:00:00', count: 1,
    }));
    let requested;
    f.handlers.set('GET /api/filters/failures', async () => failures);
    f.handlers.set('DELETE /api/filters', async request => {
        requested = request.postDataJSON().url;
        return { status: 409, json: { error: 'Multiple filters share this cache' } };
    });
    await f.go('/settings/filters');
    const rows = f.page.getByRole('row');
    await rows.filter({ hasText: 'Second' }).getByRole('button', { name: 'Remove', exact: true }).click();
    await f.page.getByText('Multiple filters share this cache').waitFor();
    assert.equal(requested, failures[1].url);
    assert.equal(await rows.filter({ hasText: 'Duplicate filter filename' }).count(), 2);

    // An unrelated addition reloads the parent configuration. Existing rows
    // must lose their unsafe actions immediately, before another failure poll.
    f.state.filters.push(...failures);
    await addFixtureFilter(f.page);
    assert.equal(await rows.filter({ hasText: 'Correct the shared filename' }).count(), 2);
    assert.equal(await rows.filter({ hasText: 'Second' }).getByRole('button').count(), 0);
});

test('shared filter caches are read-only and unrelated selections still save', async f => {
    const shared = ['First', 'Second'].map((title, index) => ({
        ...sampleFilter(title, index === 0), file_name: 'shared.txt',
    }));
    f.state.filters.push(...shared);
    f.handlers.set('GET /api/filters/failures', async () => [{
        ...shared[0], last_error: 'Duplicate filter filename in configuration', last_seen: '12:00:00', count: 1,
    }]);
    await f.go('/settings/filters');
    await f.page.getByText('Correct the shared filename', { exact: false }).waitFor();
    assert.equal(await f.page.locator('input[name="shared.txt"]:disabled').count(), 2);
    assert.equal(await f.page.getByRole('row').filter({ hasText: 'First' }).getByRole('button').count(), 0);
    await f.page.getByText('Existing list', { exact: true }).click();
    await saveButton(f.page).click();
    await eventually(() => f.calls.some(call => call.key === 'PUT /api/filters'), 'missing save');
    const saved = JSON.parse(f.calls.find(call => call.key === 'PUT /api/filters').body);
    assert.deepEqual(saved, [{ file_name: 'Existing list.txt', enabled: false }]);
});

test('adding a filter refreshes the list and preserves pending selections', async f => {
    await f.go('/settings/filters');
    await f.page.locator('input[type=checkbox]').first().uncheck();
    await addFixtureFilter(f.page);
    assert.equal(await f.page.locator('input[type=checkbox]').first().isChecked(), false);
    assert(await saveButton(f.page).isEnabled());
});

test('search resets pagination and disables Next with no matches', async f => {
    await f.go('/settings/filters');
    await f.page.getByRole('button', { name: 'Search filterlists.com' }).click();
    await f.page.getByText('Catalog list 01', { exact: true }).waitFor();
    await f.page.getByRole('button', { name: 'Next', exact: true }).click();
    await f.page.getByPlaceholder('Search by name').fill('Catalog list 01');
    await f.page.getByText('Catalog list 01', { exact: true }).waitFor();
    assert(await f.page.getByRole('button', { name: 'Next', exact: true }).isDisabled());
    await f.page.getByPlaceholder('Search by name').fill('missing name');
    assert(await f.page.getByRole('button', { name: 'Next', exact: true }).isDisabled());
});

test('failed catalog removal leaves the installed list visible', async f => {
    f.state.filters = [sampleFilter('Catalog list 01')];
    f.handlers.set('DELETE /api/filters', async () => failure);
    await f.go('/settings/filters');
    await f.page.getByRole('button', { name: 'Search filterlists.com' }).click();
    await f.page.getByRole('button', { name: 'Remove', exact: true }).click();
    await f.page.getByRole('alert').filter({ hasText: 'Disk write failed' }).waitFor();
    assert(await f.page.getByRole('button', { name: 'Remove', exact: true }).isEnabled());
});

for (const [name, route, resource, message] of [
    ['requests', '/requests', '/api/events', { now: '12:00:00', method: 'GET', url: 'https://example.test/reconnected', is_request_blocked: true }],
    ['logs', '/settings/debug', '/api/logs', { now: '12:00:00', level: 'INFO', target: 'fixture', message: 'reconnected log entry' }],
    ['statistics', '/', '/api/statistics', { ...statistics, blocked_requests: 9876 }],
]) {
    test(`${name} reconnect after disconnect and ignore malformed frames`, async f => {
        await f.go(route);
        await eventually(() => f.sockets[resource]?.length === 1, 'initial websocket missing');
        f.sockets[resource][0].close({ code: 1012, reason: 'fixture restart' });
        await eventually(() => f.sockets[resource]?.length === 2, 'websocket did not reconnect');
        const ws = f.sockets[resource][1];
        ws.send('invalid json');
        ws.send(Buffer.from([1, 2, 3]));
        ws.send(JSON.stringify(message));
        await f.page.getByText(name === 'requests' ? message.url : name === 'logs' ? message.message : '9,876', { exact: true }).waitFor();
        // Leaving the page must cancel reconnect attempts as well.
        await f.page.getByRole('link', { name: 'Settings', exact: true }).click();
        await delay(1200);
        assert.equal(f.sockets[resource].length, 2);
    });
}

test('blocking toggle recovers from a failed update without changing its state', async f => {
    f.handlers.set('PUT /api/blocking-enabled', async () => failure);
    await f.go('/');
    await f.page.getByRole('button', { name: 'Pause blocking' }).click();
    await f.page.getByRole('alert').filter({ hasText: 'Disk write failed' }).waitFor();
    assert(await f.page.getByRole('button', { name: 'Pause blocking' }).isEnabled());
    f.handlers.delete('PUT /api/blocking-enabled');
    await f.page.getByRole('button', { name: 'Pause blocking' }).click();
    await f.page.getByRole('button', { name: 'Resume blocking' }).waitFor();
});

test('PAC save locks fields until the submitted values are acknowledged', async f => {
    f.handlers.set('PUT /api/settings/pac', async () => { await delay(350); return ''; });
    await f.go('/settings/pac');
    const input = f.page.getByPlaceholder('e.g. 192.168.1.10:8100');
    await input.fill('proxy.example.test:8100');
    await saveButton(f.page).click();
    assert(await input.isDisabled());
    await f.page.getByText('Changes saved', { exact: true }).waitFor();
    assert(await saveButton(f.page).isDisabled());
});

test('PAC edits preserve the configured proxy listener and client policy', async f => {
    const domains = ['bare.test', '*.wildcard.test', '.suffix.test'];
    f.handlers.set('GET /api/settings/pac', () => ({
        pac_enabled: true, pac_serve_mode: 'proxy', pac_allowed_clients: ['192.0.2.0/24'],
        pac_host_aliases: ['router.test'], pac_proxy_host: 'router.test:8100',
        pac_direct_fqdns: domains,
    }));
    f.handlers.set('PUT /api/settings/pac', () => ({ status: 204, body: '' }));
    await f.go('/settings/pac');
    const notice = f.page.getByText(/on the proxy port for allowed clients/);
    await notice.waitFor();
    assert.equal(await f.page.getByLabel('Bypass domains').inputValue(), domains.join('\n'));
    await f.page.getByPlaceholder('e.g. 192.168.1.10:8100').fill('other.test:8100');
    await saveButton(f.page).click();
    await f.page.getByText('Changes saved', { exact: true }).waitFor();
    assert(await notice.isVisible());
    const body = JSON.parse(f.calls.find(call => call.key === 'PUT /api/settings/pac').body);
    assert.deepEqual(body.pac_direct_fqdns, domains);
    for (const field of ['pac_serve_mode', 'pac_allowed_clients', 'pac_host_aliases']) {
        assert(!Object.hasOwn(body, field));
    }
});

test('a stale PAC tab retains the draft until the operator reloads the current policy', async f => {
    const original = {
        pac_enabled: true, pac_proxy_host: null, pac_direct_ips: [], pac_direct_cidrs: {}, pac_direct_fqdns: [],
    };
    const current = {
        ...original, pac_enabled: false, pac_proxy_host: 'relay.test:3128',
        pac_serve_mode: 'proxy', pac_allowed_clients: ['127.0.0.1'], pac_host_aliases: ['relay.test'],
    };
    const get = 'GET /api/settings/pac';
    const put = 'PUT /api/settings/pac';
    f.handlers.set(get, () => original);
    await f.go('/settings/pac');
    const domains = f.page.getByLabel('Bypass domains');
    await domains.fill('draft.test');
    f.handlers.set(get, () => current);
    f.handlers.set(put, () => ({ status: 409, json: { error: 'Conflict' } }));
    await saveButton(f.page).click();
    await f.page.getByRole('alert').filter({ hasText: 'PAC settings changed elsewhere' }).waitFor();
    assert.equal(await domains.inputValue(), 'draft.test');
    assert(await saveButton(f.page).isDisabled());
    assert.deepEqual(JSON.parse(f.calls.find(c => c.key === put).body).expected, original);
    const reload = f.page.getByRole('button', { name: 'Discard draft and reload PAC settings' });
    f.handlers.set(get, () => failure);
    await reload.click();
    await f.page.getByText(/Could not reload PAC settings/).waitFor();
    assert.equal(await domains.inputValue(), 'draft.test');
    f.handlers.set(get, () => current);
    await reload.click();
    await f.page.getByText(/on the proxy port for allowed clients/).waitFor();
    assert.equal(await domains.inputValue(), '');
    assert.equal(await f.page.getByLabel('Advertised proxy host').inputValue(), current.pac_proxy_host);
    assert.equal(await f.page.getByLabel('Serve proxy.pac').isChecked(), false);
    f.handlers.set(put, () => ({ status: 204, body: '' }));
    await domains.fill('retry.test');
    await saveButton(f.page).click();
    await f.page.getByText('Changes saved', { exact: true }).waitFor();
    await domains.fill('again.test');
    await saveButton(f.page).click();
    await eventually(() => f.calls.filter(c => c.key === put).length === 3, 'Missing follow-up save');
    const updates = f.calls.filter(c => c.key === put).map(c => JSON.parse(c.body));
    assert.deepEqual(updates[1].expected, current);
    assert.equal(updates[1].pac_enabled, false);
    assert.deepEqual(updates[2].expected, { ...current, pac_direct_fqdns: ['retry.test'] });
});

test('PAC fields can clear an empty stored entry without typing a space', async f => {
    const saved = {
        pac_enabled: false, pac_proxy_host: '', pac_direct_ips: [''], pac_direct_cidrs: {}, pac_direct_fqdns: [''],
    };
    const put = 'PUT /api/settings/pac';
    f.handlers.set('GET /api/settings/pac', () => saved);
    f.handlers.set(put, () => ({ status: 204, body: '' }));
    await f.go('/settings/pac');
    await f.page.getByRole('button', { name: 'Remove empty proxy host' }).click();
    assert(await saveButton(f.page).isEnabled());
    await f.page.getByRole('button', { name: 'Remove empty IP entry' }).click();
    const domains = f.page.getByLabel('Bypass domains');
    await domains.fill('temporary.test');
    await domains.clear();
    assert.equal(await f.page.getByRole('button', { name: 'Remove empty domain entry' }).count(), 0);
    await f.page.getByLabel('Serve proxy.pac').check();
    await saveButton(f.page).click();
    await f.page.getByText('Changes saved', { exact: true }).waitFor();
    const body = JSON.parse(f.calls.find(c => c.key === put).body);
    assert.deepEqual(body, {
        pac_enabled: true, pac_proxy_host: null, pac_direct_ips: [], pac_direct_cidrs: {}, pac_direct_fqdns: [],
        expected: saved,
    });
});

test('PAC disable preserves unedited rules and a rejected draft can be corrected', async f => {
    const saved = {
        pac_enabled: true, pac_proxy_host: ' server.test:3128 ',
        pac_direct_ips: [' 192.0.2.3 ', ''], pac_direct_fqdns: [' invalid..test '],
        pac_direct_cidrs: {},
    };
    const put = 'PUT /api/settings/pac';
    f.handlers.set('GET /api/settings/pac', () => saved);
    f.handlers.set(put, () => ({ status: 422, json: { error: 'Invalid PAC bypass domain' } }));
    await f.go('/settings/pac');
    await f.page.getByLabel('Serve proxy.pac').uncheck();
    const domains = f.page.getByLabel('Bypass domains');
    await domains.fill('new..test');
    await saveButton(f.page).click();
    await f.page.getByRole('alert').filter({ hasText: 'Invalid PAC bypass domain' }).waitFor();
    assert.equal(await domains.inputValue(), 'new..test');
    assert(await saveButton(f.page).isEnabled());
    await domains.fill(saved.pac_direct_fqdns[0]);
    f.handlers.set(put, () => ({ status: 204, body: '' }));
    await saveButton(f.page).click();
    await f.page.getByText('Changes saved', { exact: true }).waitFor();
    const requests = f.calls.filter(call => call.key === put).map(call => JSON.parse(call.body));
    assert.deepEqual(requests, [
        { ...saved, pac_enabled: false, pac_direct_fqdns: ['new..test'], expected: saved },
        { ...saved, pac_enabled: false, expected: saved },
    ]);
});

test('PAC can be disabled without losing a stored subnet with a missing mask', async f => {
    const cidrs = { '192.0.2.0': '', '198.51.100.0': '24' };
    const put = 'PUT /api/settings/pac';
    f.handlers.set('GET /api/settings/pac', () => ({ pac_enabled: true, pac_direct_cidrs: cidrs }));
    f.handlers.set(put, () => ({ status: 204, body: '' }));
    await f.go('/settings/pac');
    await f.page.getByLabel('Serve proxy.pac').uncheck();
    const input = f.page.getByPlaceholder('10.0.0.0 255.0.0.0');
    const saved = await input.inputValue();
    await input.fill('198.51.100.0');
    await f.page.getByText(/Line 1: expected/).waitFor();
    assert(await saveButton(f.page).isDisabled());
    await input.fill(saved);
    await saveButton(f.page).click();
    await f.page.getByText('Changes saved', { exact: true }).waitFor();
    const body = JSON.parse(f.calls.find(call => call.key === put).body);
    assert.equal(body.pac_enabled, false);
    assert.deepEqual(body.pac_direct_cidrs, cidrs);
    assert.equal(await input.inputValue(), saved);
    await input.fill('192.0.2.0/24');
    await saveButton(f.page).click();
    await eventually(() => f.calls.filter(call => call.key === put).length === 2, 'Missing subnet edit');
    const edited = JSON.parse(f.calls.filter(call => call.key === put)[1].body);
    assert.deepEqual(edited.pac_direct_cidrs, { '192.0.2.0': '24' });
});

test('general settings recover from non-JSON save errors', async f => {
    f.handlers.set('PUT /api/settings/network', async () => ({ status: 502, body: '<h1>Bad Gateway</h1>', contentType: 'text/html' }));
    await f.go('/settings/general');
    await f.page.locator('input[type=text]').nth(3).fill('http://proxy.example.test');
    await saveButton(f.page).click();
    await f.page.getByRole('alert').filter({ hasText: 'HTTP 502' }).waitFor();
    assert(await saveButton(f.page).isEnabled());
});

test('CA validation is read-only and successful replacement clears both PEM fields', async f => {
    const put = 'PUT /api/settings/ca-certificate';
    const validate = 'POST /api/settings/ca-certificate/validate';
    f.handlers.set(validate, () => ({ status: 204, body: '' }));
    f.handlers.set(put, () => ({ status: 500, json: { error: 'Could not save configuration' } }));
    await f.go('/settings/general');
    const cert = f.page.getByLabel('CA Certificate', { exact: true });
    const key = f.page.getByLabel('CA Certificate Key', { exact: true });
    await cert.fill('fixture cert');
    await key.fill('fixture key');
    await eventually(() => f.calls.some(call => call.key === validate), 'CA validation missing');
    assert(!f.calls.some(call => call.key === put));
    await saveButton(f.page).click();
    await f.page.getByRole('alert').filter({ hasText: 'Could not save configuration' }).waitFor();
    assert.equal(await key.inputValue(), 'fixture key');
    f.handlers.set(put, () => ({ status: 204, body: '' }));
    await saveButton(f.page).click();
    await f.page.getByText('Changes saved', { exact: true }).waitFor();
    assert.equal(await key.inputValue(), '');
    assert.equal(await cert.inputValue(), '');
    assert(await saveButton(f.page).isDisabled());
    assert.deepEqual(JSON.parse(f.calls.find(call => call.key === put).body),
        { ca_certificate: 'fixture cert', ca_private_key: 'fixture key' });
    assert(!f.calls.some(call => call.key === 'PUT /api/settings/network'));
});

test('clearing the GUI URL sends an empty string and leaves other settings out of the update', async f => {
    const network = { bind_addr: '127.0.0.1', proxy_port: 8100, web_port: 8200, tls: false, doh: { mode: 'off' } };
    f.handlers.set('GET /api/settings/network', () => ({
        ...network, gui_url: 'https://admin.example.test', pac_enabled: true, tls_key_path: 'web.key',
    }));
    await f.go('/settings/general');
    const url = f.page.getByLabel('GUI URL');
    await url.waitFor();
    assert.equal(await url.inputValue(), 'https://admin.example.test');
    await url.fill('');
    await saveButton(f.page).click();
    await eventually(() => f.calls.some(call => call.key === 'PUT /api/settings/network'), 'network settings not submitted');
    const body = JSON.parse(f.calls.find(call => call.key === 'PUT /api/settings/network').body);
    assert.deepEqual(body, { ...network, gui_url: '' });
});

test('failed automatic debug saves restore the confirmed value', async f => {
    f.handlers.set('PUT /api/settings/debug', async () => failure);
    await f.go('/settings/debug');
    await f.page.locator('select').first().selectOption('debug');
    await f.page.getByRole('alert').waitFor();
    assert.equal(await f.page.locator('select').first().inputValue(), 'info');
});

test('debug log exclusions save, survive a page reload, and can be removed', async f => {
    await f.go('/settings/debug');
    const save = f.page.getByRole('button', { name: 'Save log exclusions' });
    await save.waitFor();
    assert(await save.isDisabled());
    await f.page.getByLabel('Ignore domains in logs').fill(' example.test \n\n*.private.test');
    await f.page.getByLabel('Ignore messages in logs').fill(' Connection reset \nHTTP session inside CONNECT');
    await save.click();
    await eventually(() => save.isDisabled(), 'exclusions were not saved');
    assert.deepEqual(f.state.debug.log_excluded_domains, ['example.test', '*.private.test']);
    assert.deepEqual(f.state.debug.log_excluded_messages, ['Connection reset', 'HTTP session inside CONNECT']);
    await f.go('/settings/debug');
    await eventually(async () => await f.page.getByLabel('Ignore domains in logs').inputValue() === 'example.test\n*.private.test', 'saved domains were not restored');
    assert.equal(await f.page.getByLabel('Ignore messages in logs').inputValue(), 'Connection reset\nHTTP session inside CONNECT');
    await f.page.getByLabel('Ignore domains in logs').fill('');
    await f.page.getByLabel('Ignore messages in logs').fill('');
    await save.click();
    await eventually(async () => f.state.debug.log_excluded_domains.length === 0, 'exclusions were not removed');
    assert.deepEqual(f.state.debug.log_excluded_messages, []);
});

test('debug exclusion save errors retain drafts and only successful saves refresh logs', async f => {
    f.handlers.set('PUT /api/settings/debug', async () => ({ status: 422, json: { error: 'Use hostname patterns without a scheme' } }));
    await f.go('/settings/debug');
    await eventually(async () => f.sockets['/api/logs']?.length === 1, 'log stream did not connect');
    f.sockets['/api/logs'][0].send(JSON.stringify({ now: '12:00:00', level: 'DEBUG', target: 'privaxy', message: 'GET https://example.test/' }));
    await f.page.getByRole('cell', { name: 'GET https://example.test/', exact: true }).waitFor();
    await f.page.getByLabel('Ignore domains in logs').fill('https://example.test/');
    const save = f.page.getByRole('button', { name: 'Save log exclusions' });
    await save.click();
    await f.page.getByRole('alert').filter({ hasText: 'Use hostname patterns without a scheme' }).waitFor();
    assert.equal(await f.page.getByLabel('Ignore domains in logs').inputValue(), 'https://example.test/');
    assert(await save.isEnabled());
    assert.equal(f.sockets['/api/logs'].length, 1);
    f.handlers.delete('PUT /api/settings/debug');
    await f.page.getByLabel('Ignore domains in logs').fill('example.test');
    await save.click();
    await eventually(async () => f.sockets['/api/logs'].length === 2, 'saved exclusions did not refresh the log stream');
    assert.equal(await f.page.getByRole('cell', { name: 'GET https://example.test/', exact: true }).count(), 0);
});

test('debug automatic saves leave exclusion drafts unsaved', async f => {
    await f.go('/settings/debug');
    await f.page.getByLabel('Ignore domains in logs').fill('draft.test');
    await f.page.getByLabel('Log level', { exact: true }).selectOption('debug');
    await eventually(async () => f.state.debug.log_level === 'debug', 'log level was not saved');
    assert.deepEqual(f.state.debug.log_excluded_domains, []);
    assert.equal(await f.page.getByLabel('Ignore domains in logs').inputValue(), 'draft.test');
    assert(await f.page.getByRole('button', { name: 'Save log exclusions' }).isEnabled());
});

test('debug exclusion edits during a save remain available for the next save', async f => {
    f.handlers.set('PUT /api/settings/debug', async request => {
        await delay(400);
        f.state.debug = request.postDataJSON();
        return '';
    });
    await f.go('/settings/debug');
    await f.page.getByLabel('Ignore messages in logs').fill('first message');
    const save = f.page.getByRole('button', { name: 'Save log exclusions' });
    await save.click();
    await f.page.getByLabel('Ignore messages in logs').fill('second message');
    await eventually(() => save.isEnabled(), 'new draft was incorrectly marked saved');
    assert.deepEqual(f.state.debug.log_excluded_messages, ['first message']);
    assert.equal(await f.page.getByLabel('Ignore messages in logs').inputValue(), 'second message');
});

test('authentication service failures show a retry instead of a login form', async f => {
    f.handlers.set('GET /api/auth/status', async () => failure);
    await f.page.goto('http://privaxy.test/');
    await f.page.getByRole('alert').waitFor();
    f.handlers.delete('GET /api/auth/status');
    await f.page.getByRole('button', { name: 'Retry', exact: true }).click();
    await f.page.getByRole('button', { name: 'Sign out' }).waitFor();
});

test('userscript loading failures remain retryable', async f => {
    f.handlers.set('GET /api/userscripts', async () => failure);
    await f.go('/settings/userscripts');
    await f.page.getByRole('alert').waitFor();
    // A load failure must not disappear along with a timed success/error banner.
    await delay(4200);
    f.handlers.delete('GET /api/userscripts');
    await f.page.getByRole('button', { name: 'Retry loading userscripts' }).click();
    await f.page.getByText('Installed scripts', { exact: true }).waitFor();
});

test('excluding TLS failures preserves drafts without restoring removed hosts', async f => {
    const failures = ['first.example.test', 'second.example.test'].map(host => ({ host, last_seen: '12:00:00', count: 1, likely_pinning: true, last_error: 'certificate rejected' }));
    f.handlers.set('GET /api/tls-failures', async () => failures);
    f.handlers.set('POST /api/exclusions/add', async request => {
        f.state.text += '\n' + request.postDataJSON();
        return { added: true };
    });
    await f.go('/settings/exclusions');
    await f.page.locator('#exclusions').fill('draft.example.test');
    await f.page.getByRole('button', { name: 'Exclude', exact: true }).first().click();
    await eventually(async () => (await f.page.locator('#exclusions').inputValue()).includes('first.example.test'), 'new exclusion missing from draft');
    await f.page.locator('#exclusions').fill('draft.example.test');
    await f.page.getByRole('button', { name: 'Exclude', exact: true }).click();
    await eventually(async () => (await f.page.locator('#exclusions').inputValue()).includes('second.example.test'), 'second exclusion missing from draft');
    assert.equal(await f.page.locator('#exclusions').inputValue(), 'draft.example.test\nsecond.example.test');
});

test('failed defaults fetch keeps exclusion edits intact', async f => {
    f.handlers.set('GET /api/exclusions/defaults', async () => failure);
    await f.go('/settings/exclusions');
    await f.page.locator('#exclusions').fill('draft.example.test');
    await f.page.getByRole('button', { name: 'Reset to defaults' }).click();
    await f.page.getByRole('alert').filter({ hasText: 'Disk write failed' }).waitFor();
    assert.equal(await f.page.locator('#exclusions').inputValue(), 'draft.example.test');
    f.handlers.delete('GET /api/exclusions/defaults');
    await f.page.getByRole('button', { name: 'Reset to defaults' }).click();
    await eventually(async () => await f.page.locator('#exclusions').inputValue() === 'default.example.test', 'defaults did not load');
    assert.equal(f.state.text, '! saved rules', 'loading defaults must not save automatically');
});

test('statistics require opt-in and preserve exclusions after a failed save', async f => {
    await f.go('/settings/statistics');
    const enabled = f.page.getByLabel('Enable persistent statistics');
    await enabled.waitFor();
    assert(!(await enabled.isChecked()));
    await enabled.check();
    await f.page.getByLabel('Privacy level').selectOption('full');
    await f.page.getByLabel('Exclude domains from statistics and request logs').fill('Example.test\n*.PRIVATE.test');
    await f.page.getByLabel('Exclude clients from statistics and request logs').fill('192.0.2.1\n2001:db8::1');
    await f.page.getByRole('button', { name: 'Add client name' }).click();
    await f.page.getByLabel('Client IP address').fill('2001:0db8::2');
    await f.page.getByLabel('Client name', { exact: true }).fill('Laptop');
    f.handlers.set('PUT /api/settings/statistics', () => ({ status: 500, json: { error: 'disk full fixture' } }));
    await f.page.getByRole('button', { name: 'Save statistics settings' }).click();
    await f.page.getByRole('alert').filter({ hasText: 'disk full fixture' }).waitFor();
    assert.equal(await f.page.getByLabel('Exclude domains from statistics and request logs').inputValue(), 'Example.test\n*.PRIVATE.test');
    assert(!(await f.page.getByRole('button', { name: 'Save statistics settings' }).isDisabled()));
    const body = JSON.parse(f.calls.find(call => call.key === 'PUT /api/settings/statistics').body);
    assert.deepEqual(body.excluded_domains, ['example.test', '*.private.test']);
    assert.deepEqual(body.excluded_clients, ['192.0.2.1', '2001:db8::1']);
    assert.deepEqual(body.client_names, { '2001:db8::2': 'Laptop' });
    assert.equal(body.enabled, true);
    assert.equal(body.privacy, 'full');
});

test('statistics settings lock while saving and report paused storage', async f => {
    await f.go('/settings/statistics');
    await f.page.getByLabel('Enable persistent statistics').check();
    f.handlers.set('PUT /api/settings/statistics', async request => {
        await delay(400);
        return { config: request.postDataJSON(), status: { ...historyStatus, error: 'storage unavailable fixture' } };
    });
    await f.page.getByRole('button', { name: 'Save statistics settings' }).click();
    assert(await f.page.getByLabel('Privacy level').isDisabled());
    assert(await f.page.getByLabel('Exclude domains from statistics and request logs').isDisabled());
    await f.page.getByRole('alert').filter({ hasText: 'storage unavailable fixture' }).waitFor();
    assert(!(await f.page.getByRole('button', { name: 'Save statistics settings' }).isDisabled()));
});

test('clearing history requires confirmation and reports delete failures', async f => {
    await f.go('/settings/statistics');
    await f.page.getByRole('button', { name: 'Clear saved history…' }).click();
    assert(!f.calls.some(c => c.key === 'DELETE /api/history'));
    await f.page.getByRole('button', { name: 'Cancel', exact: true }).click();
    assert(!f.calls.some(c => c.key === 'DELETE /api/history'));
    f.handlers.set('DELETE /api/history', () => ({ status: 500, json: { error: 'delete failed fixture' } }));
    await f.page.getByRole('button', { name: 'Clear saved history…' }).click();
    await f.page.getByRole('button', { name: 'Delete saved history', exact: true }).click();
    await f.page.getByRole('alert').filter({ hasText: 'delete failed fixture' }).waitFor();
    assert.equal(f.calls.filter(c => c.key === 'DELETE /api/history').length, 1);
});

test('history renders redacted rows and passes paging and filter parameters', async f => {
    const urls = [];
    f.handlers.set('GET /api/settings/statistics', () => ({ ...historySettings, config: { ...historySettings.config, enabled: true } }));
    f.handlers.set('WS /api/history/live', request => {
        urls.push(new URL(request.url()));
        return { ...historySnapshot, requests: [{ ...historySnapshot.requests[0], domain: null, client: null }] };
    });
    await f.go('/history');
    await f.page.getByRole('cell', { name: 'Hidden', exact: true }).first().waitFor();
    assert.equal(await f.page.getByRole('cell', { name: 'Hidden', exact: true }).count(), 3);
    await f.page.getByRole('button', { name: 'Older requests' }).click();
    await eventually(() => urls.some(u => u.searchParams.get('before') === '200'), 'cursor was not sent');
    await f.page.getByLabel('Request history filter').selectOption('true');
    await eventually(() => urls.some(u => u.searchParams.get('blocked') === 'true' && !u.searchParams.has('before')), 'filter did not reset the cursor');
    await f.page.getByLabel('Time range').selectOption('168');
    await eventually(() => urls.some(u => u.searchParams.get('hours') === '168'), 'time range not sent');
});

test('history ignores stale responses when its time range changes', async f => {
    f.handlers.set('GET /api/settings/statistics', () => ({ ...historySettings, config: { ...historySettings.config, enabled: true } }));
    f.handlers.set('WS /api/history/live', async request => {
        const hours = new URL(request.url()).searchParams.get('hours');
        if (hours === '168') await delay(500);
        return { ...historySnapshot, requests: [{ ...historySnapshot.requests[0], domain: `range-${hours}.test` }] };
    });
    await f.go('/history');
    await f.page.getByRole('cell', { name: 'range-24.test', exact: true }).waitFor();
    await f.page.getByLabel('Time range').selectOption('168');
    await f.page.getByLabel('Time range').selectOption('720');
    await f.page.getByRole('cell', { name: 'range-720.test', exact: true }).waitFor();
    await delay(650);
    assert.equal(await f.page.getByRole('cell', { name: 'range-168.test', exact: true }).count(), 0);
});

test('phone settings and navigation fit a 375px viewport', async f => {
    await f.page.setViewportSize({ width: 375, height: 812 });
    for (const route of ['/', '/requests', '/history', '/settings/statistics', '/settings/general', '/settings/pac', '/settings/debug', '/settings/filters', '/settings/exclusions', '/settings/account', '/settings/userscripts']) {
        await f.go(route);
        await delay(150);
        const width = await f.page.evaluate(() => ({ actual: document.documentElement.scrollWidth, viewport: innerWidth }));
        const overflowing = await f.page.evaluate(() => Array.from(document.querySelectorAll('body *')).filter(e => e.getBoundingClientRect().right > innerWidth + 1).slice(0, 8).map(e => `${e.tagName}.${e.className}`));
        if (process.env.PRIVAXY_UI_SCREENSHOTS) {
            const dir = process.env.PRIVAXY_UI_SCREENSHOTS;
            await fs.mkdir(dir, { recursive: true });
            await f.page.screenshot({ path: path.join(dir, `${route.replaceAll('/', '_') || 'dashboard'}.png`), fullPage: true });
        }
        assert(width.actual <= width.viewport + 1, `${route} overflows: ${JSON.stringify(width)} ${JSON.stringify(overflowing)}`);
    }
});

(async () => {
    const browser = await chromium.launch({ executablePath: process.env.PRIVAXY_UI_BROWSER || undefined, headless: true });
    let failed = 0;
    const selected = tests.filter(test => !process.env.PRIVAXY_UI_TEST || test.name.includes(process.env.PRIVAXY_UI_TEST));
    try {
        for (const { name, fn } of selected) {
            const f = await fixture(browser);
            try {
                await fn(f);
                assert.deepEqual(f.errors, [], 'uncaught browser errors');
                console.log(`PASS ${name}`);
            } catch (error) {
                failed++;
                console.error(`FAIL ${name}: ${error.message}`);
                if (f.errors.length) console.error(f.errors);
            } finally {
                await f.context.close();
            }
        }
    } finally {
        await browser.close();
    }
    console.log(`${selected.length - failed}/${selected.length} browser checks passed`);
    process.exitCode = failed ? 1 : 0;
})().catch(error => { console.error(error); process.exitCode = 1; });
