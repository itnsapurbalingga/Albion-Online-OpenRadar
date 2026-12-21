const STATE_ENDPOINT = '/api/mitm/state';
const PATCH_ENDPOINT = '/api/mitm/inpath';
const UNREACHABLE = 'Radar backend unreachable';

export class MITMToggles {
    constructor(container) {
        this.container = container;
        this.destroyed = false;
        this.input = container.querySelector('[data-setting="settingDebugMitmInPath"]');
        this.onChange = this.onChange.bind(this);
        this.input?.addEventListener('change', this.onChange);
    }

    destroy() {
        this.destroyed = true;
        this.input?.removeEventListener('change', this.onChange);
    }

    isHost() {
        return this.container.dataset.isHost === 'true';
    }

    setReason(text) {
        const label = this.input?.closest('label');
        if (!label) return;
        let reason = label.querySelector('[data-backend-reason]');
        if (!text) { reason?.remove(); return; }
        if (!reason) {
            reason = document.createElement('span');
            reason.dataset.backendReason = '';
            reason.className = 'text-xs text-base-content/50';
            label.append(reason);
        }
        reason.textContent = text;
    }

    applyState({inPath}) {
        const host = this.isHost();
        if (this.input) {
            this.input.checked = inPath;
            this.input.disabled = !host;
        }
        this.setReason(null);
    }

    disableAll() {
        if (this.input) this.input.disabled = true;
        this.setReason(UNREACHABLE);
    }

    async load() {
        let data;
        try {
            const resp = await fetch(STATE_ENDPOINT);
            if (this.destroyed) return;
            if (!resp.ok) throw new Error(`status ${resp.status}`);
            data = await resp.json();
            if (this.destroyed) return;
        } catch {
            if (this.destroyed) return;
            this.disableAll();
            return;
        }
        this.applyState(data);
    }

    async onChange(_event) {
        if (this.destroyed) return;
        try {
            const resp = await fetch(PATCH_ENDPOINT, {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({inPath: this.input.checked}),
            });
            if (!resp.ok) throw new Error(await resp.text());
            const data = await resp.json();
            if (this.destroyed) return;
            this.applyState(data);
        } catch (err) {
            if (this.destroyed) return;
            window.toast?.error?.(err?.message ?? String(err));
            await this.load();
        }
    }
}
