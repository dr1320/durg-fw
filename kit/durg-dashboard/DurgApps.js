/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * Dashboard widget "Applications and malware" (kit .53): applications identified by Layer 7
 * detection (TLS name, QUIC, DNS) and the antivirus detections of the last 24 hours.
 */

import {esc, summary, style, fmt} from './DurgDash.js';

export default class DurgApps extends BaseWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 60;
    }

    getGridOptions() {
        return {sizeToContent: 650};
    }

    getMarkup() {
        style();
        return $('<div class="durgd" id="durgapps-body"><span class="durgd-empty">…</span></div>');
    }

    async onWidgetTick() {
        const d = await summary(this);
        const $b = $('#durgapps-body');
        if (!d) {
            $b.html('<span class="durgd-empty">Status summary not available</span>');
            return;
        }
        const apps = d.apps || {};
        const top = (apps.top || []).slice(0, 6);
        let h = '<div class="durgd-row" style="justify-content:space-between"><span class="durgd-h">Applications seen</span><span class="durgd-muted">' +
            esc(fmt(apps.total)) + ' detections · ' + esc(fmt(apps.blocked)) + ' blocked</span></div>';
        if (!top.length) {
            h += '<div class="durgd-empty">No applications identified (Layer 7 detection needs Intrusion Detection with the app-control rules).</div>';
        } else {
            const max = Math.max(1, ...top.map(a => a.count || 0));
            for (const a of top) {
                h += '<div style="padding:5px 0"><div class="durgd-row" style="justify-content:space-between"><span>' + esc(a.app) +
                    ' <span class="durgd-muted">· ' + esc(a.category) + '</span>' + (a.blocked ? ' <span class="durgd-tag durgd-t-ext">' + esc(a.blocked) + ' blocked</span>' : '') +
                    '</span><b>' + esc(fmt(a.count)) + '</b></div><div class="durgd-meter"><div style="width:' + ((a.count || 0) / max * 100) + '%"></div></div></div>';
            }
        }
        const av = d.av || {};
        h += '<div class="durgd-row" style="justify-content:space-between;margin-top:6px"><span class="durgd-h">Malware blocked</span><b>' + esc(fmt(av.detections_24h)) + '</b></div>';
        const det = av.top_detections || [];
        if (!det.length) {
            h += '<div class="durgd-muted">No malware found in the last 24 hours.</div>';
        } else {
            h += '<ul class="durgd-list">';
            for (const x of det) {
                h += '<li><span class="grow">' + esc(x.name) + '</span><b>' + esc(x.count) + '</b></li>';
            }
            h += '</ul>';
        }
        $b.html(h);
    }
}
