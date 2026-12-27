/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * DURG-FW kit 142: report sections as reusable parts. Each section renders the same data shape - the unit's
 * status summary (api/durgcms/status/summary, the dashboard) or a Security report (api/durgcms/report/get) -
 * and is used by a dashboard widget AND by Reporting: Security report. Every value is escaped (addresses,
 * domain names and change texts come from traffic or from users).
 *
 *   firewall(d, days)   blocked connections (per hour for one day, per day for a longer period), ports, sources, states
 *   security(d)         self-test, entropy health tests, TLS log destinations (revocation check), firmware updates
 *   changes(d, max)     configuration changes by user
 *   vpn(d)              WireGuard peers, IPsec SAs, OpenVPN instances, failed IPsec authentications
 *   webfilter(d)        web proxy requests and refusals (URL filter), top refused domains
 *   dns(d)              DNS blocklist entries and blocked queries (when the resolver keeps statistics)
 *   compare(d)          key figures of this period against the previous one (reports only)
 */

import {esc, fmt, style, summary} from './DurgDash.js';

export {style};

const PORT_NAMES = {'22': 'SSH', '23': 'telnet', '25': 'SMTP', '53': 'DNS', '80': 'HTTP', '123': 'NTP', '135': 'RPC',
    '137': 'NetBIOS', '139': 'NetBIOS', '161': 'SNMP', '443': 'HTTPS', '445': 'SMB', '500': 'IKE', '1433': 'MS SQL',
    '1900': 'SSDP', '3306': 'MySQL', '3389': 'RDP', '4500': 'IPsec NAT-T', '5060': 'SIP', '5900': 'VNC', '8080': 'HTTP alt'};

function list(rows, empty) {
    if (!rows.length) {
        return '<ul class="durgd-list"><li class="durgd-muted">' + esc(empty) + '</li></ul>';
    }
    return '<ul class="durgd-list">' + rows.map(r => '<li><span class="grow ' + (r.mono ? 'durgd-mono' : '') + '">' + esc(r.label) +
        (r.note ? ' <span class="durgd-muted">' + esc(r.note) + '</span>' : '') + '</span><b class="r">' + esc(r.value) + '</b></li>').join('') + '</ul>';
}

function kpis(items) {
    return '<div class="durgd-kpis">' + items.map(k => '<div class="durgd-kpi"><span class="durgd-muted">' + esc(k[0]) + '</span><b' +
        (k[2] ? ' class="durgd-' + k[2] + '"' : '') + '>' + esc(k[1]) + '</b></div>').join('') + '</div>';
}

/* bars for any number of bins: values[], labels for the axis (first, middle, last) */
export function barsN(values, color, axis, label) {
    const max = Math.max(1, ...values.map(v => v || 0));
    let h = '<div class="durgd-bars" role="img" aria-label="' + esc(label) + '">';
    for (const v of values) {
        h += '<div><div title="' + esc(fmt(v || 0)) + '" style="height:' + ((v || 0) / max * 100) + '%;background:' + color + '"></div></div>';
    }
    return h + '</div><div class="durgd-axis">' + axis.map(a => '<span>' + esc(a) + '</span>').join('') + '</div>';
}

export function firewall(d, days) {
    const pf = d.pf || {};
    const byDay = (days || 1) > 1 && Array.isArray(d.blocked_by_day) && d.blocked_by_day.length > 1;
    let h = kpis([['Blocked connections', fmt(pf.blocked_logged_24h)],
        ['Connections now', pf.states === null || pf.states === undefined ? '-' : fmt(pf.states) + (pf.state_limit ? ' / ' + fmt(pf.state_limit) : '')]]);
    if (byDay) {
        const v = d.blocked_by_day.map(x => x.count);
        h += '<div class="durgd-h">Blocked per day</div>' + barsN(v, '#B91C1C',
            [d.blocked_by_day[0].day, d.blocked_by_day[d.blocked_by_day.length - 1].day], 'Blocked connections per day');
    } else {
        h += '<div class="durgd-h">Blocked per hour, last 24 hours</div>' + barsN(pf.blocked_by_hour || [], '#B91C1C',
            ['24 h ago', '18 h', '12 h', '6 h', 'now'], 'Blocked connections per hour');
    }
    h += '<div class="durgd-h">Most blocked ports</div>' + list((pf.top_blocked_ports || []).map(p => ({
        label: p.port, note: PORT_NAMES[String(p.port).split('/')[0]] || '', value: fmt(p.count), mono: true})), 'none logged');
    h += '<div class="durgd-h">Most blocked sources</div>' + list((pf.top_blocked_sources || []).map(p => ({
        label: p.ip, value: fmt(p.count), mono: true})), 'none logged');
    return h;
}

export function security(d) {
    const e = d.evidence || {};
    const st = e.selftest || '';
    const ok = /0 failed/.test(st);
    let h = kpis([['Self-test (boot)', st ? (ok ? 'passed' : 'FAILED') : 'unknown', st ? (ok ? 'ok' : 'bad') : 'warn'],
        ['Entropy health tests', e.rng_health_tests === undefined || e.rng_health_tests === null ? '-' : (e.rng_health_tests ? 'on' : 'off'),
            e.rng_health_tests ? (e.rng_failures ? 'bad' : 'ok') : 'warn'],
        ['Configuration changes', fmt(e.config_changes_count)]]);
    if (st) {
        h += '<div class="durgd-muted">' + esc(st) + (e.selftest_time ? ' - ' + esc(e.selftest_time) : '') +
            (e.rng_failures ? ' - entropy health test failures in the period: ' + esc(e.rng_failures) : '') + '</div>';
    }
    h += '<div class="durgd-h">TLS log destinations</div>' + list((e.tls_destinations || []).map(x => ({
        label: x.destination, note: x.revocation_check ? 'revocation check on' : 'revocation check off', value: x.state, mono: true})),
        'no TLS log destination');
    h += '<div class="durgd-h">Firmware updates</div>' + list((e.firmware_updates || []).slice(0, 5).map(x => ({
        label: (x.time || '').replace('T', ' ').slice(0, 16) + '  ' + (x.release || '-'), note: x.message, value: x.result})),
        'none in the period');
    return h;
}

export function changes(d, max) {
    const e = d.evidence || {};
    const rows = (e.config_changes || []).slice(0, max || 25);
    return kpis([['Configuration changes', fmt(e.config_changes_count)]]) + list(rows.map(x => ({
        label: (x.time || '').replace('T', ' ').slice(0, 16) + '  ' + (x.user || ''), note: x.change, value: ''})), 'none in the period');
}

export function vpn(d) {
    const v = d.vpn || {};
    let h = kpis([['WireGuard peers connected', fmt(v.wireguard_connected) + ' / ' + fmt(v.wireguard_peers)],
        ['IPsec tunnels up', fmt(v.ipsec_established) + (v.ipsec_connecting ? ' (+' + fmt(v.ipsec_connecting) + ' connecting)' : '')],
        ['OpenVPN instances', fmt(v.openvpn_instances)],
        ['Failed IPsec logins', fmt(v.ipsec_auth_failures), v.ipsec_auth_failures ? 'warn' : '']]);
    h += '<div class="durgd-h">WireGuard peers</div>' + list((v.peers || []).map(p => ({
        label: p.tunnel + '  ' + p.endpoint, value: p.state, mono: true})), 'no WireGuard peer');
    return h;
}

export function webfilter(d) {
    const p = d.proxy || {};
    let h = kpis([['Web proxy', p.enabled ? 'on' : 'off', p.enabled ? 'ok' : ''], ['Requests', fmt(p.requests)],
        ['Refused (URL filter)', fmt(p.denied), p.denied ? 'warn' : '']]);
    h += '<div class="durgd-h">Most refused sites</div>' + list((p.top_denied || []).map(x => ({label: x.domain, value: fmt(x.count), mono: true})),
        'none in the period');
    return h;
}

export function dns(d) {
    const n = d.dns || {};
    let h = kpis([['Blocklist entries', n.blocklist_entries === null || n.blocklist_entries === undefined ? '-' : fmt(n.blocklist_entries)],
        ['Queries', n.statistics ? fmt(n.queries) : '-'], ['Blocked queries', n.statistics ? fmt(n.blocked) : '-']]);
    if (!n.statistics) {
        return h + '<div class="durgd-muted">The DNS resolver keeps no query statistics (DNS Resolver: General: statistics).</div>';
    }
    return h + '<div class="durgd-muted">Statistics of the resolver since ' + esc(n.statistics_since || '-') + '.</div>' +
        '<div class="durgd-h">Most blocked domains</div>' + list((n.top_blocked || []).map(x => ({label: x.domain, value: fmt(x.count), mono: true})), 'none');
}

export function compare(d) {
    const p = d.previous;
    if (!p) {
        return '';
    }
    const a = (d.ids || {}).alerts_24h || {};
    const rows = [['IDS alerts', a.total, p.ids_alerts], ['IDS blocked', a.blocked, p.ids_blocked],
        ['Firewall blocks', (d.pf || {}).blocked_logged_24h, p.fw_blocked], ['Antivirus detections', (d.av || {}).detections_24h, p.av_detections],
        ['Failed logins', (d.logins || {}).failed_24h, p.failed_logins], ['Web filter refusals', (d.proxy || {}).denied, p.proxy_denied],
        ['Failed IPsec logins', (d.vpn || {}).ipsec_auth_failures, p.ipsec_auth_failures],
        ['Configuration changes', (d.evidence || {}).config_changes_count, p.config_changes]];
    let h = '<table class="table table-condensed"><thead><tr><th>Figure</th><th>This period</th><th>Previous period</th><th>Change</th></tr></thead><tbody>';
    for (const [l, c, q] of rows) {
        const cn = Number(c || 0), qn = Number(q || 0), dlt = cn - qn;
        const arrow = dlt > 0 ? '▲ +' + fmt(dlt) : (dlt < 0 ? '▼ ' + fmt(dlt) : '=');
        h += '<tr><td>' + esc(l) + '</td><td>' + esc(fmt(cn)) + '</td><td>' + esc(fmt(qn)) + '</td><td>' + esc(arrow) + '</td></tr>';
    }
    return h + '</tbody></table><div class="durgd-muted">Previous period: ' + esc((p.from || '').slice(0, 16).replace('T', ' ')) +
        ' to ' + esc((p.to || '').slice(0, 16).replace('T', ' ')) + ' (UTC).</div>';
}

/* a dashboard widget that shows one section from the shared status summary */
export function sectionWidget(name, render, link) {
    return class extends BaseWidget {
        constructor(config) {
            super(config);
            this.tickTimeout = 60;
        }

        getGridOptions() {
            return {sizeToContent: 650};
        }

        getMarkup() {
            style();
            return $('<div class="durgd" id="' + name + '-body"><span class="durgd-empty">…</span></div>');
        }

        async onWidgetTick() {
            const d = await summary(this);
            const $b = $('#' + name + '-body');
            if (!d) {
                $b.html('<span class="durgd-empty">Status summary not available</span>');
                return;
            }
            $b.html(render(d) + (link ? '<div style="margin-top:8px"><a href="' + link[0] + '">' + esc(link[1]) + '</a></div>' : ''));
        }
    };
}
