/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * Dashboard widget "Threats, last 24 hours" (kit .53): totals, intrusion alerts per hour and the
 * top signatures, from the unit's status summary.
 */

import {esc, summary, style, fmt, bars} from './DurgDash.js';

export default class DurgThreats extends BaseWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 60;
    }

    getGridOptions() {
        return {sizeToContent: 650};
    }

    getMarkup() {
        style();
        return $('<div class="durgd" id="durgthreats-body"><span class="durgd-empty">…</span></div>');
    }

    async onWidgetTick() {
        const d = await summary(this);
        const $b = $('#durgthreats-body');
        if (!d) {
            $b.html('<span class="durgd-empty">Status summary not available</span>');
            return;
        }
        const ids = d.ids || {};
        const a = ids.alerts_24h || {};
        const pf = d.pf || {};
        const lg = d.logins || {};
        const kpi = (label, value, sub, color, href) =>
            '<a class="durgd-kpi" href="' + href + '" style="text-decoration:none;color:inherit"><span class="durgd-muted">' + esc(label) + '</span>' +
            '<b style="color:' + color + '">' + esc(value) + '</b><span class="durgd-muted">' + esc(sub) + '</span></a>';
        let h = '<div class="durgd-kpis">' +
            kpi('Threats detected', fmt(a.total), (a.high || 0) + ' high · ' + (a.medium || 0) + ' medium', '#1D4ED8', '/ui/ids#alerts') +
            kpi('Blocked by IPS', fmt(a.blocked), ids.mode === 'ips' ? 'inline prevention' : 'IDS only: not blocking', '#C2410C', '/ui/ids#alerts') +
            kpi('Malware blocked', fmt((d.av || {}).detections_24h), 'web downloads and scans', '#7C2D12', '/ui/diagnostics/log/core/cicap') +
            kpi('Failed logins', fmt(lg.failed_24h), 'GUI ' + (lg.gui || 0) + ' · SSH ' + (lg.ssh || 0) + ' · console ' + (lg.console || 0), '#B45309', '/ui/diagnostics/log/core/audit') +
            kpi('Packets blocked', fmt(pf.blocked_logged_24h), 'logged by block rules', '#0F172A', '/ui/diagnostics/firewall/log') +
            '</div>';
        h += '<div class="durgd-row" style="justify-content:space-between"><span class="durgd-h">Intrusion alerts per hour</span>' +
            '<span class="durgd-legend"><span><i style="background:#1D4ED8"></i>alerts</span></span></div>';
        h += bars([{values: ids.alerts_by_hour || [], color: '#1D4ED8'}], 'Intrusion alerts per hour, last 24 hours, ' + (a.total || 0) + ' in total');
        h += '<div class="durgd-h">Top threats</div>';
        const sigs = ids.top_signatures || [];
        if (!sigs.length) {
            h += '<div class="durgd-empty">No intrusion alerts in the last 24 hours.</div>';
        } else {
            h += '<ul class="durgd-list">';
            for (const s of sigs) {
                const lvl = s.severity <= 1 ? ['High', 1] : (s.severity === 2 ? ['Medium', 2] : ['Low', 3]);
                h += '<li><span class="durgd-sev durgd-s' + lvl[1] + '">' + lvl[0] + '</span><span class="grow" title="' + esc(s.signature) + '">' +
                    esc(s.signature) + '</span><b>' + esc(s.count) + '</b></li>';
            }
            h += '</ul>';
        }
        $b.html(h);
    }
}
