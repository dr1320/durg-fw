/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * DURG-FW dashboard (kit .53): shared helpers of the Durg* widgets. One status-summary request
 * (api/durgcms/status/summary, cached 4 min on the unit) is shared by all widgets on the page.
 * Every value is escaped (signature names, application names and addresses come from traffic).
 */

const CACHE_MS = 60000;

export function esc(v) {
    return $('<div/>').text(v === undefined || v === null ? '' : String(v)).html();
}

export async function summary(widget) {
    const g = globalThis;
    g.__durgDash = g.__durgDash || {at: 0, promise: null};
    const c = g.__durgDash;
    if (!c.promise || Date.now() - c.at > CACHE_MS) {
        c.at = Date.now();
        c.promise = widget.ajaxCall('/api/durgcms/status/summary').catch(() => null);
    }
    const d = await c.promise;
    return (d && typeof d === 'object' && d.schema) ? d : null;
}

export function fmt(n) {
    n = Number(n || 0);
    if (n >= 1000000) {
        return (n / 1000000).toFixed(1) + ' M';
    }
    if (n >= 10000) {
        return (n / 1000).toFixed(1) + ' k';
    }
    return n.toLocaleString();
}

/* internal = RFC 1918, CGNAT, loopback, link-local, ULA */
export function isInternal(ip) {
    ip = String(ip || '');
    if (ip.indexOf(':') >= 0) {
        return /^(fc|fd|fe8|fe9|fea|feb|::1$)/i.test(ip);
    }
    const p = ip.split('.').map(Number);
    return p[0] === 10 || p[0] === 127 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
        (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127);
}

export function style() {
    if (document.getElementById('durg-dash-style')) {
        return;
    }
    const css = `
.durgd{font-size:13px;line-height:1.4;text-align:left;width:100%;padding:4px 10px;box-sizing:border-box}
.durgd *{text-align:inherit}
.durgd-muted{color:#475569;font-size:12px}
.durgd-row{display:flex;flex-wrap:wrap;gap:10px;align-items:center}
.durgd-verdict{display:flex;gap:12px;align-items:center;padding-right:14px;margin-right:4px;border-right:1px solid #E2E8F0}
.durgd-verdict b{font-size:20px;display:block}
.durgd-ok{color:#15803D}.durgd-warn{color:#B45309}.durgd-bad{color:#B91C1C}
.durgd-shield{width:44px;height:44px;border-radius:50%;display:flex;align-items:center;justify-content:center}
.durgd-chip{display:flex;gap:8px;align-items:center;padding:7px 11px;border-radius:9px}
.durgd-chip i{width:9px;height:9px;border-radius:50%;flex:none;display:inline-block}
.durgd-chip span{display:block}
.durgd-chip .l{font-size:11px;color:#475569}.durgd-chip .v{font-size:13px;font-weight:600;color:#0F172A}
.durgd-c-ok{background:#DCFCE7}.durgd-c-ok i{background:#15803D}
.durgd-c-warn{background:#FEF3C7}.durgd-c-warn i{background:#B45309}
.durgd-c-bad{background:#FEE2E2}.durgd-c-bad i{background:#B91C1C}
.durgd-c-off{background:#F1F5F9}.durgd-c-off i{background:#64748B}
.durgd-kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin-bottom:12px}
.durgd-kpi{background:#F8FAFC;border-radius:10px;padding:10px 12px}
.durgd-kpi b{display:block;font-size:24px;line-height:1.2}
.durgd-bars{display:flex;align-items:flex-end;gap:3px;height:110px;border-bottom:1px solid #CBD5E1}
.durgd-bars>div{flex:1 1 0;display:flex;flex-direction:column-reverse;height:100%;min-width:2px}
.durgd-axis{display:flex;justify-content:space-between;font-size:11px;color:#475569;margin-top:4px}
.durgd-list{list-style:none;margin:8px 0 0;padding:0}
.durgd-list li{display:flex;gap:8px;align-items:center;padding:6px 0;border-top:1px solid #F1F5F9}
.durgd-list .grow{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.durgd-list .ip{flex:none;min-width:8.5em}
.durgd-list .r{margin-left:auto;text-align:right}
.durgd-mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.durgd-tag{font-size:11px;font-weight:600;padding:2px 8px;border-radius:999px;white-space:nowrap}
.durgd-t-int{background:#E0F2FE;color:#075985}.durgd-t-ext{background:#FFEDD5;color:#9A3412}
.durgd-sev{font-size:11px;font-weight:600;padding:2px 7px;border-radius:6px;flex:none}
.durgd-s1{background:#FEE2E2;color:#B91C1C}.durgd-s2{background:#FEF3C7;color:#B45309}.durgd-s3{background:#E0F2FE;color:#075985}
.durgd-meter{height:6px;background:#E2E8F0;border-radius:3px;margin-top:3px}
.durgd-meter>div{height:6px;border-radius:3px;background:#0B2D5B}
.durgd-legend{display:flex;gap:12px;flex-wrap:wrap;font-size:11px;color:#475569}
.durgd-legend i{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:4px;vertical-align:-1px}
.durgd-h{font-weight:600;margin:10px 0 2px}
.durgd-empty{color:#475569;padding:10px 0}`;
    $('<style id="durg-dash-style"/>').text(css).appendTo('head');
}

/* a 24-hour bar chart: series = [{values:[24], color}] stacked bottom-up */
export function bars(series, label) {
    const max = Math.max(1, ...series[0].values.map((_, i) => series.reduce((s, x) => s + (x.values[i] || 0), 0)));
    let h = '<div class="durgd-bars" role="img" aria-label="' + esc(label) + '">';
    for (let i = 0; i < 24; i++) {
        h += '<div>';
        for (const s of series) {
            const v = s.values[i] || 0;
            h += '<div title="' + esc(v) + '" style="height:' + (v / max * 100) + '%;background:' + s.color + '"></div>';
        }
        h += '</div>';
    }
    return h + '</div><div class="durgd-axis"><span>24 h ago</span><span>18 h</span><span>12 h</span><span>6 h</span><span>now</span></div>';
}
