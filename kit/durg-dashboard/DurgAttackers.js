/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * Dashboard widget "Who is attacking" (kit .53): the sources of intrusion alerts, firewall blocks
 * and failed logins in the last 24 hours, merged, each marked internal or external.
 */

import {esc, summary, style, fmt, isInternal} from './DurgDash.js';

export default class DurgAttackers extends BaseWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 60;
    }

    getGridOptions() {
        return {sizeToContent: 650};
    }

    getMarkup() {
        style();
        return $('<div class="durgd" id="durgattackers-body"><span class="durgd-empty">…</span></div>');
    }

    async onWidgetTick() {
        const d = await summary(this);
        const $b = $('#durgattackers-body');
        if (!d) {
            $b.html('<span class="durgd-empty">Status summary not available</span>');
            return;
        }
        const m = {};
        const add = (list, kind) => (list || []).forEach(x => {
            m[x.ip] = m[x.ip] || {ip: x.ip, alerts: 0, blocks: 0, logins: 0};
            m[x.ip][kind] += x.count || 0;
        });
        add((d.ids || {}).top_sources, 'alerts');
        add((d.pf || {}).top_blocked_sources, 'blocks');
        add((d.logins || {}).top_sources, 'logins');
        // alerts and failed logins weigh more than blocked packets
        const rows = Object.values(m).sort((a, b) => (b.alerts * 20 + b.logins * 20 + b.blocks) - (a.alerts * 20 + a.logins * 20 + a.blocks)).slice(0, 8);
        let h = '<div class="durgd-muted">Sources of intrusion alerts, blocked packets and failed logins, last 24 hours</div>';
        if (!rows.length) {
            $b.html(h + '<div class="durgd-empty">No attack sources recorded.</div>');
            return;
        }
        h += '<ul class="durgd-list">';
        for (const r of rows) {
            const what = [];
            if (r.alerts) {
                what.push(fmt(r.alerts) + ' alerts');
            }
            if (r.logins) {
                what.push(fmt(r.logins) + ' failed logins');
            }
            if (r.blocks) {
                what.push(fmt(r.blocks) + ' blocked');
            }
            const int = isInternal(r.ip);
            h += '<li style="flex-wrap:wrap"><span class="durgd-mono ip">' + esc(r.ip) + '</span><span class="durgd-tag ' + (int ? 'durgd-t-int">internal' : 'durgd-t-ext">external') +
                '</span><span class="durgd-muted r">' + esc(what.join(' · ')) + '</span></li>';
        }
        h += '</ul><div class="durgd-muted" style="margin-top:8px">An internal source with many alerts may be an infected or misused host.</div>';
        $b.html(h);
    }
}
