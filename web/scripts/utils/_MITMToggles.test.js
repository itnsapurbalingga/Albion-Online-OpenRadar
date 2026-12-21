// synthetic: fetch stubbed, no real backend.
import {describe, test, expect, beforeEach, afterEach, vi} from 'vitest';

const {MITMToggles} = await import('./MITMToggles.js');

function buildContainer(isHost = 'true') {
    document.body.innerHTML = `
        <div data-is-host="${isHost}">
            <label>
                <input type="checkbox" id="settingDebugMitmInPath" data-setting="settingDebugMitmInPath">
            </label>
        </div>`;
    return document.querySelector('[data-is-host]');
}

describe('MITMToggles', () => {
    let container;

    beforeEach(() => {
        container = buildContainer();
        globalThis.fetch = vi.fn();
        window.toast = {error: vi.fn(), success: vi.fn()};
        localStorage.clear();
    });

    afterEach(() => {
        document.body.innerHTML = '';
        vi.restoreAllMocks();
        delete window.toast;
        localStorage.clear();
    });

    test('load GETs once and sets the toggle from the response', async () => {
        globalThis.fetch.mockResolvedValueOnce({ok: true, json: async () => ({enabled: true, inPath: true})});

        const toggles = new MITMToggles(container);
        await toggles.load();

        expect(container.querySelector('#settingDebugMitmInPath').checked).toBe(true);
        expect(globalThis.fetch).toHaveBeenCalledTimes(1);
        expect(globalThis.fetch).toHaveBeenCalledWith('/api/mitm/state');
    });

    test('a toggle change POSTs inPath and applies the response', async () => {
        globalThis.fetch
            .mockResolvedValueOnce({ok: true, json: async () => ({enabled: true, inPath: false})})
            .mockResolvedValueOnce({ok: true, json: async () => ({enabled: true, inPath: true})});

        const toggles = new MITMToggles(container);
        await toggles.load();

        const input = container.querySelector('#settingDebugMitmInPath');
        input.checked = true;
        input.dispatchEvent(new Event('change'));
        await vi.waitFor(() => expect(globalThis.fetch).toHaveBeenCalledTimes(2));

        const post = globalThis.fetch.mock.calls[1];
        expect(post[0]).toBe('/api/mitm/inpath');
        expect(post[1].method).toBe('POST');
        expect(JSON.parse(post[1].body)).toEqual({inPath: true});
        expect(input.checked).toBe(true);
    });

    test('a non-2xx POST shows the error body and restores the checked state from a fresh GET', async () => {
        globalThis.fetch
            .mockResolvedValueOnce({ok: true, json: async () => ({enabled: true, inPath: true})})
            .mockResolvedValueOnce({ok: false, status: 500, text: async () => 'mitm failed: no server address'})
            .mockResolvedValueOnce({ok: true, json: async () => ({enabled: true, inPath: true})});

        const toggles = new MITMToggles(container);
        await toggles.load();

        const input = container.querySelector('#settingDebugMitmInPath');
        input.checked = false;
        input.dispatchEvent(new Event('change'));
        await vi.waitFor(() => expect(globalThis.fetch).toHaveBeenCalledTimes(3));

        expect(window.toast.error).toHaveBeenCalledWith('mitm failed: no server address');
        expect(input.checked).toBe(true);
    });

    test('a GET failure disables the toggle with the unreachable reason', async () => {
        globalThis.fetch.mockRejectedValueOnce(new Error('connection refused'));

        const toggles = new MITMToggles(container);
        await toggles.load();

        expect(container.querySelector('#settingDebugMitmInPath').disabled).toBe(true);
        expect(container.textContent).toContain('Radar backend unreachable');
    });

    test('a non-host container stays disabled after a successful GET', async () => {
        container = buildContainer('false');
        globalThis.fetch.mockResolvedValueOnce({ok: true, json: async () => ({enabled: true, inPath: true})});

        const toggles = new MITMToggles(container);
        await toggles.load();

        expect(container.querySelector('#settingDebugMitmInPath').disabled).toBe(true);
    });

    test('destroy stops binding after an awaited GET', async () => {
        let resolveGet;
        globalThis.fetch.mockReturnValueOnce(new Promise(resolve => { resolveGet = resolve; }));

        const toggles = new MITMToggles(container);
        const pending = toggles.load();
        toggles.destroy();
        resolveGet({ok: true, json: async () => ({enabled: true, inPath: true})});
        await pending;

        const input = container.querySelector('#settingDebugMitmInPath');
        expect(input.checked).toBe(false);
        expect(input.disabled).toBe(false);
    });
});
