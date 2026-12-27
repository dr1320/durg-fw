/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * Dashboard widget "Protection status" (kit .53): one verdict and one chip per protection -
 * intrusion prevention, antivirus, signature ages, AI assistant, file integrity, web GUI
 * certificate, disk - green / amber / red, from the unit's status summary.
 */

import {esc, summary, style} from './DurgDash.js';

export default class DurgStatus extends BaseWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 60;
    }

    getGridOptions() {
        return {sizeToContent: 400};
    }

    getMarkup() {
        style();
        return $('<div class="durgd"><div class="durgd-row" id="durgstatus-row"><span class="durgd-empty">…</span></div></div>');
    }

    static chips(d) {
        const out = [];
        const add = (label, value, tone) => out.push({label, value, tone});
        const ids = d.ids || {};
        if (!ids.enabled) {
            add('Intrusion prevention', 'Off', 'bad');
        } else if (!ids.running) {
            add('Intrusion prevention', 'Enabled, not running', 'bad');
        } else {
            add('Intrusion prevention', ids.mode === 'ips' ? 'IPS inline (blocking)' : 'IDS (detect only)', ids.mode === 'ips' ? 'ok' : 'warn');
        }
        const a = ids.rules_age_days;
        add('IDS signatures', a === null || a === undefined ? 'unknown' : a + ' day' + (a === 1 ? '' : 's') + ' old',
            a === null || a === undefined ? 'warn' : (a <= 7 ? 'ok' : (a <= 30 ? 'warn' : 'bad')));
        const av = d.av || {};
        if (av.clamav_enabled || av.cicap_enabled) {
            const run = av.clamav_running && (!av.cicap_enabled || av.cicap_running);
            const age = av.db_age_days;
            add('Antivirus', run ? ('On' + (age !== null && age !== undefined ? ' · signatures ' + age + ' d' : '')) : 'Enabled, not running',
                !run ? 'bad' : (age === null || age === undefined || age <= 7 ? 'ok' : (age <= 30 ? 'warn' : 'bad')));
        } else {
            add('Antivirus', 'Off', 'off');
        }
        const ai = d.ai || {};
        if (ai.installed) {
            add('AI assistant', ai.enabled ? ('On' + (ai.pending ? ' · ' + ai.pending + ' waiting' : '')) : 'Off', ai.enabled ? 'ok' : 'off');
        }
        const ig = d.integrity || {};
        const im = {clean: ['No changes', 'ok'], changed: [(ig.changed_count || 0) + ' files changed', 'bad'],
            package_changes: ['Package files changed', 'warn'], never: ['Not checked yet', 'warn']};
        const iv = im[ig.result] || ['unknown', 'warn'];
        add('File integrity', iv[0], iv[1]);
        const c = d.cert || {};
        if (c.gui_days_left !== null && c.gui_days_left !== undefined) {
            add('Web GUI certificate', c.gui_days_left + ' days left', c.gui_days_left > 30 ? 'ok' : (c.gui_days_left > 7 ? 'warn' : 'bad'));
        }
        const disk = (d.disk || []).reduce((m, x) => Math.max(m, x.used_pct || 0), 0);
        add('Disk', disk + ' % used', disk < 80 ? 'ok' : (disk < 90 ? 'warn' : 'bad'));
        if (d.product_version) {
            add('Firmware', String(d.product_version).replace(/-amd64$/, ''), 'ok');
        }
        return out;
    }

    async onWidgetTick() {
        const d = await summary(this);
        const $row = $('#durgstatus-row');
        if (!d) {
            $row.html('<span class="durgd-empty">Status summary not available</span>');
            return;
        }
        const chips = DurgStatus.chips(d);
        const bad = chips.filter(c => c.tone === 'bad').length;
        const warn = chips.filter(c => c.tone === 'warn').length;
        const tone = bad ? 'bad' : (warn ? 'warn' : 'ok');
        const word = bad ? 'Action needed' : (warn ? 'Protected, check items' : 'Protected');
        const color = {ok: ['#DCFCE7', '#15803D'], warn: ['#FEF3C7', '#B45309'], bad: ['#FEE2E2', '#B91C1C']}[tone];
        const green = chips.filter(c => c.tone === 'ok').length;
        let h = '<div class="durgd-verdict"><div class="durgd-shield" style="background:' + color[0] + '">' +
            '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="' + color[1] + '" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z"></path>' +
            (tone === 'ok' ? '<path d="M8.5 12l2.5 2.5 4.5-5"></path>' : '<path d="M12 8v5"></path><path d="M12 16.5v.5"></path>') + '</svg></div>' +
            '<div><b class="durgd-' + tone + '">' + esc(word) + '</b><span class="durgd-muted">' + green + ' of ' + chips.length + ' checks green</span></div></div>';
        for (const c of chips) {
            h += '<div class="durgd-chip durgd-c-' + c.tone + '"><i></i><div><span class="l">' + esc(c.label) + '</span><span class="v">' + esc(c.value) + '</span></div></div>';
        }
        $row.html(h);
    }
}
