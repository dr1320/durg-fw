{#
 # DURG-FW kit .51: Reporting: Security report
 # The status summary of this firewall for a period (1, 7 or 30 days), as tables to print or save as CSV.
 # Everything from the unit is shown as text (.text()), never as HTML.
 #}
<style>
    .dr-kv td:first-child { width: 35%; font-weight: 600; }
    .dr-sec { margin-top: 18px; }
    .dr-help { color: #777; font-size: 90%; }
    .dr-badge { display: inline-block; padding: 1px 7px; border-radius: 3px; font-weight: 600; font-size: 85%; }
    .dr-ok { background: #dff0d8; color: #2b542c; }
    .dr-bad { background: #f2dede; color: #843534; }
    .dr-warn { background: #fcf8e3; color: #8a6d3b; }
    @media print {
        #dr_toolbar, .dr-noprint, .page-head, nav, aside, header, footer, #navigation { display: none !important; }
        .content-box { box-shadow: none !important; border: 0 !important; }
    }
</style>

<script type="module">
// kit 142: the firewall, security-function, change, VPN, web-filter and DNS sections are the shared parts of the
// dashboard widgets (DurgSections.js); this page adds the period choice, comparison, archive and schedule
import * as S from '/ui/js/widgets/DurgSections.js';
$(function () {
    S.style();
    function part(html) { return $('<div class="durgd" style="padding:0"/>').html(html); }
    'use strict';
    var last = null;

    function td(v) { return $('<td/>').text(v == null || v === '' ? '-' : String(v)); }
    function kvTable(rows) {
        var t = $('<table class="table table-condensed dr-kv"/>');
        rows.forEach(function (r) { t.append($('<tr/>').append(td(r[0]), td(r[1]))); });
        return t;
    }
    function listTable(head, rows) {
        var t = $('<table class="table table-condensed table-striped"/>'), h = $('<tr/>');
        head.forEach(function (c) { h.append($('<th/>').text(c)); });
        t.append($('<thead/>').append(h));
        var b = $('<tbody/>');
        if (!rows.length) { b.append($('<tr/>').append($('<td/>').attr('colspan', head.length).text('{{ lang._("none") }}'))); }
        rows.forEach(function (r) { var tr = $('<tr/>'); r.forEach(function (c) { tr.append(td(c)); }); b.append(tr); });
        return t.append(b);
    }
    function section(title, body) {
        return $('<div class="dr-sec"/>').append($('<h3/>').text(title), body);
    }
    function onoff(v) { return v ? '{{ lang._("on") }}' : '{{ lang._("off") }}'; }

    var fp = '', text = '', archid = '';
    function render(r) {
        var out = $('#dr_report').empty(), ids = r.ids || {}, a = ids.alerts_24h || {}, apps = r.apps || {}, av = r.av || {},
            g = r.integrity || {}, l = r.logins || {}, c = r.cert || {}, ai = r.ai || {}, comp = r.components || {};
        var days = r.period_days || 1;
        $('#dr_title').text('{{ lang._("Security report") }}: ' + (r.custom_range ? (r.period_from || '').slice(0, 10) + ' {{ lang._("to") }} ' + (r.period_to || '').slice(0, 10)
            : (days === 1 ? '{{ lang._("last 24 hours") }}' : '{{ lang._("last") }} ' + days + ' {{ lang._("days") }}')));
        out.append(section('{{ lang._("Overview") }}', kvTable([
            ['{{ lang._("Firmware") }}', r.product_version],
            ['{{ lang._("Report generated (UTC)") }}', r.generated],
            ['{{ lang._("Period (UTC)") }}', (r.period_from || '').replace('T', ' ').slice(0, 16) + ' - ' + (r.period_to || '').replace('T', ' ').slice(0, 16)],
            ['{{ lang._("Report fingerprint (SHA-256)") }}', fp],
            ['{{ lang._("Archived as") }}', archid],
            ['{{ lang._("Uptime (hours)") }}', r.uptime_s ? Math.round(r.uptime_s / 3600) : null],
            ['{{ lang._("Components") }}', 'IDS ' + (comp.ids || '-') + ', {{ lang._("applications") }} ' + (comp.apps === '1' ? 'on' : 'off') +
                ', {{ lang._("antivirus") }} ' + (comp.av === '1' ? 'on' : 'off') + ', AI ' + (comp.ai || '-')]
        ])));
        if (r.previous) {
            out.append(section('{{ lang._("Compared with the previous period") }}', part(S.compare(r))));
        }
        out.append(section('{{ lang._("Intrusion detection (IDS/IPS)") }}', $('<div/>').append(
            kvTable([
                ['{{ lang._("State") }}', onoff(ids.enabled) + (ids.mode ? ' (' + ids.mode.toUpperCase() + ')' : '') + (ids.enabled && !ids.running ? ' - {{ lang._("NOT RUNNING") }}' : '')],
                ['{{ lang._("Rule set") }}', (ids.rules_date || '-') + (ids.rules_age_days != null ? ' (' + ids.rules_age_days + ' {{ lang._("days old") }})' : '')],
                ['{{ lang._("Alerts") }}', a.total],
                ['{{ lang._("High / medium / low") }}', [a.high, a.medium, a.low].join(' / ')],
                ['{{ lang._("Dropped (IPS)") }}', a.blocked]
            ]),
            $('<h4/>').text('{{ lang._("Top signatures") }}'),
            listTable(['SID', '{{ lang._("Signature") }}', '{{ lang._("Severity") }}', '{{ lang._("Count") }}'],
                (ids.top_signatures || []).map(function (s) { return [s.sid, s.signature, s.severity, s.count]; })),
            $('<h4/>').text('{{ lang._("Top sources") }}'),
            listTable(['{{ lang._("Address") }}', '{{ lang._("Alerts") }}'], (ids.top_sources || []).map(function (s) { return [s.ip, s.count]; }))
        )));
        out.append(section('{{ lang._("Applications (Layer 7)") }}', $('<div/>').append(
            kvTable([['{{ lang._("Detections") }}', apps.total], ['{{ lang._("Blocked") }}', apps.blocked]]),
            listTable(['{{ lang._("Application") }}', '{{ lang._("Category") }}', '{{ lang._("Detections") }}', '{{ lang._("Blocked") }}'],
                (apps.top || []).map(function (x) { return [x.app, x.category, x.count, x.blocked]; }))
        )));
        out.append(section('{{ lang._("Antivirus") }}', $('<div/>').append(
            kvTable([
                ['{{ lang._("Antivirus engine") }}', onoff(av.clamav_enabled) + (av.clamav_enabled && !av.clamav_running ? ' - {{ lang._("NOT RUNNING") }}' : '')],
                ['{{ lang._("Signatures") }}', (av.db_date || '-') + (av.db_age_days != null ? ' (' + av.db_age_days + ' {{ lang._("days old") }})' : '')],
                ['{{ lang._("Detections") }}', av.detections_24h]
            ]),
            listTable(['{{ lang._("Detection") }}', '{{ lang._("Count") }}'], (av.top_detections || []).map(function (x) { return [x.name, x.count]; }))
        )));
        out.append(section('{{ lang._("File integrity") }}', $('<div/>').append(
            kvTable([['{{ lang._("Result") }}', g.result], ['{{ lang._("Last check (UTC)") }}', g.last_check], ['{{ lang._("Changed files") }}', g.changed_count]]),
            listTable(['{{ lang._("Change") }}'], (g.changed || []).map(function (x) { return [x]; }))
        )));
        out.append(section('{{ lang._("Logins") }}', $('<div/>').append(
            kvTable([['{{ lang._("Failed logins") }}', l.failed_24h], ['{{ lang._("Web GUI / SSH / console") }}', [l.gui, l.ssh, l.console].join(' / ')]]),
            listTable(['{{ lang._("Address") }}', '{{ lang._("Failures") }}'], (l.top_sources || []).map(function (s) { return [s.ip, s.count]; }))
        )));
        out.append(section('{{ lang._("Firewall") }}', part(S.firewall(r, days))));
        out.append(section('{{ lang._("Security functions") }}', part(S.security(r))));
        out.append(section('{{ lang._("Configuration changes") }}', part(S.changes(r, 25))));
        out.append(section('{{ lang._("VPN") }}', part(S.vpn(r))));
        out.append(section('{{ lang._("Web filter") }}', part(S.webfilter(r))));
        out.append(section('{{ lang._("DNS blocklist") }}', part(S.dns(r))));
        out.append(section('{{ lang._("AI assistant") }}', kvTable([
            ['{{ lang._("State") }}', ai.installed ? onoff(ai.enabled) + (ai.llm ? ' ({{ lang._("with language model") }})' : '') : '{{ lang._("not installed") }}'],
            ['{{ lang._("Findings waiting for a decision") }}', ai.pending],
            ['{{ lang._("Active blocks") }}', ai.active_blocks]
        ])));
        out.append(section('{{ lang._("Certificate and disk") }}', kvTable([
            ['{{ lang._("Web GUI certificate valid to (UTC)") }}', c.gui_expires],
            ['{{ lang._("Days left") }}', c.gui_days_left]
        ].concat((r.disk || []).map(function (d) { return ['{{ lang._("Disk") }} ' + d.mount, d.used_pct + ' %']; })))));
    }

    function csv(r) {
        var rows = [['section', 'item', 'value']], ids = r.ids || {}, a = ids.alerts_24h || {};
        function add(s, k, v) { rows.push([s, k, v == null ? '' : v]); }
        var pf = r.pf || {}, ev = r.evidence || {};
        add('overview', 'firmware', r.product_version); add('overview', 'generated', r.generated); add('overview', 'period_days', r.period_days);
        add('overview', 'report_sha256', fp);
        ['total', 'high', 'medium', 'low', 'blocked'].forEach(function (k) { add('ids', 'alerts_' + k + '_in_period', a[k]); });
        (ids.top_signatures || []).forEach(function (s) { add('ids_signature', s.sid + ' ' + s.signature, s.count); });
        (ids.top_sources || []).forEach(function (s) { add('ids_source', s.ip, s.count); });
        ((r.apps || {}).top || []).forEach(function (x) { add('application', x.app + ' (' + x.category + ')', x.count); });
        add('antivirus', 'detections_in_period', (r.av || {}).detections_24h);
        ((r.av || {}).top_detections || []).forEach(function (x) { add('antivirus_detection', x.name, x.count); });
        add('integrity', 'result', (r.integrity || {}).result);
        ((r.integrity || {}).changed || []).forEach(function (x) { add('integrity_change', x, ''); });
        add('logins', 'failed_in_period', (r.logins || {}).failed_24h);
        ((r.logins || {}).top_sources || []).forEach(function (s) { add('login_source', s.ip, s.count); });
        add('ai', 'pending', (r.ai || {}).pending);
        add('firewall', 'blocked_in_period', pf.blocked_logged_24h); add('firewall', 'states', pf.states);
        (r.blocked_by_day || []).forEach(function (d) { add('firewall_blocked_by_day', d.day, d.count); });
        (pf.top_blocked_ports || []).forEach(function (x) { add('firewall_blocked_port', x.port, x.count); });
        (pf.top_blocked_sources || []).forEach(function (x) { add('firewall_blocked_source', x.ip, x.count); });
        add('security_functions', 'selftest', ev.selftest); add('security_functions', 'rng_health_tests', ev.rng_health_tests ? 'on' : 'off');
        add('security_functions', 'rng_failures_in_period', ev.rng_failures);
        (ev.tls_destinations || []).forEach(function (x) { add('tls_log_destination', x.destination, (x.revocation_check ? 'check on: ' : 'check off: ') + x.state); });
        (ev.firmware_updates || []).forEach(function (x) { add('firmware_update', x.time + ' ' + x.release, x.result); });
        add('security_functions', 'config_changes_in_period', ev.config_changes_count);
        (ev.config_changes || []).forEach(function (x) { add('config_change', x.time + ' ' + x.user, x.change); });
        var vp = r.vpn || {}, px = r.proxy || {}, dn = r.dns || {};
        add('overview', 'period_from', r.period_from); add('overview', 'period_to', r.period_to);
        add('vpn', 'wireguard_connected', vp.wireguard_connected); add('vpn', 'wireguard_peers', vp.wireguard_peers);
        add('vpn', 'ipsec_established', vp.ipsec_established); add('vpn', 'ipsec_auth_failures_in_period', vp.ipsec_auth_failures);
        add('web_filter', 'requests_in_period', px.requests); add('web_filter', 'refused_in_period', px.denied);
        (px.top_denied || []).forEach(function (x) { add('web_filter_refused', x.domain, x.count); });
        add('dns_blocklist', 'entries', dn.blocklist_entries); add('dns_blocklist', 'blocked_queries', dn.statistics ? dn.blocked : '');
        if (r.previous) { Object.keys(r.previous).forEach(function (k) { add('previous_period', k, r.previous[k]); }); }
        return rows.map(function (row) {
            return row.map(function (v) {
                v = String(v);
                if (/^[=+\-@]/.test(v)) { v = "'" + v; }        // no formulas in spreadsheets
                return '"' + v.replace(/"/g, '""') + '"';
            }).join(',');
        }).join('\r\n');
    }

    function load() {
        $('#dr_busy').show();
        var q = $('#dr_days').val() === 'custom' ? { from: $('#dr_from').val(), to: $('#dr_to').val() } : { days: $('#dr_days').val() };
        ajaxGet('/api/durgcms/report/get', q, function (r) {
            $('#dr_busy').hide();
            if (r && r.status === 'ok' && typeof r.report === 'string') {
                try { text = r.report; fp = r.fingerprint || ''; archid = r.id || ''; r = JSON.parse(text); r.status = 'ok'; } catch (e) { r = null; }
            }
            loadArchive();
            if (!r || r.status !== 'ok') { $('#dr_report').empty().append($('<p class="text-danger"/>').text((r && r.message) || '{{ lang._("Report not available.") }}')); return; }
            last = r;
            render(r);
        });
    }

    $('#dr_days').change(function () {
        $('.dr-custom').toggle($(this).val() === 'custom');
        if ($(this).val() !== 'custom') { load(); }
    });
    $('#dr_make').click(load);

    // kit 142: report archive (newest 30, manual and scheduled) - download a stored report exactly as fingerprinted
    function loadArchive() {
        ajaxGet('/api/durgcms/report/archive', {}, function (r) {
            var b = $('#dr_archive tbody').empty();
            ((r && r.reports) || []).forEach(function (x) {
                var a = $('<a href="#"/>').text('{{ lang._("JSON") }}').click(function (e) {
                    e.preventDefault();
                    ajaxGet('/api/durgcms/report/download', { id: x.id }, function (d) {
                        if (!d || d.status !== 'ok') { return; }
                        var blob = new Blob([d.report], { type: 'application/json' }), l = document.createElement('a');
                        l.href = URL.createObjectURL(blob); l.download = 'durg-fw-security-report-' + x.id + '.json';
                        document.body.appendChild(l); l.click(); l.remove();
                    });
                });
                // kit 143: e-mail this report now (kept in the outbox if the mail server cannot take it)
                var m = $('<a href="#"/>').text('{{ lang._("E-mail") }}').click(function (e) {
                    e.preventDefault();
                    $('#dr_mail_msg').text('{{ lang._("Sending...") }}');
                    ajaxCall('/api/durgcms/report/mail', { id: x.id }, function (d) {
                        $('#dr_mail_msg').text((d && d.message) || '{{ lang._("no answer") }}');
                        loadOutbox();
                    });
                });
                b.append($('<tr/>').append(td((x.generated || '').replace('T', ' ').slice(0, 19)),
                    td((x.from || '').slice(0, 10) + ' - ' + (x.to || '').slice(0, 10)), td(x.source), td(x.user),
                    $('<td class="durgd-mono" style="font-size:11px"/>').text(x.sha256), $('<td/>').append(a, ' ', m)));
            });
            if (!b.children().length) { b.append($('<tr/>').append($('<td colspan="6"/>').text('{{ lang._("none") }}'))); }
        });
    }

    // kit 143: outbox - e-mails waiting for the mail server (tried again every hour)
    function loadOutbox() {
        ajaxGet('/api/durgcms/report/outbox', {}, function (r) {
            var o = (r && r.outbox) || [], el = $('#dr_outbox').empty();
            if (!o.length) { el.text('{{ lang._("Outbox: empty (every e-mail was delivered).") }}'); return; }
            el.text('{{ lang._("Outbox: waiting for the mail server") }}: ');
            o.forEach(function (x) {
                el.append($('<div/>').text(x.id + ' -> ' + (x.to || []).join(', ') + ' (' + x.attempts + ' {{ lang._("attempts") }}, ' +
                    '{{ lang._("last error") }}: ' + x.last_error + ')'));
            });
        });
    }
    // kit 143: known providers fill in server, port and encryption (any other server: enter it by hand)
    var providers = {
        gmail: ['smtp.gmail.com', 587, 'starttls'], m365: ['smtp.office365.com', 587, 'starttls'],
        outlook: ['smtp-mail.outlook.com', 587, 'starttls'], yahoo: ['smtp.mail.yahoo.com', 465, 'tls'],
        zoho: ['smtp.zoho.com', 465, 'tls'], zohoin: ['smtp.zoho.in', 465, 'tls']
    };
    $('#dr_provider').change(function () {
        var p = providers[$(this).val()];
        if (!p) { return; }
        $('[id="schedule.smtp_host"]').val(p[0]); $('[id="schedule.smtp_port"]').val(p[1]);
        $('[id="schedule.smtp_security"]').val(p[2]).selectpicker('refresh');
    });
    $('#dr_mailtest').click(function () {
        $('#dr_schedule_msg').text('{{ lang._("Saving and sending a test e-mail...") }}');
        saveFormToEndpoint('/api/durgcms/schedule/set', 'frm_schedule', function () {
            ajaxCall('/api/durgcms/report/mailtest', {}, function (d) {
                $('#dr_schedule_msg').text((d && d.status === 'ok' ? '{{ lang._("Test e-mail") }} ' : '{{ lang._("Test e-mail NOT sent") }}: ') +
                    ((d && d.message) || '{{ lang._("no answer") }}'));
            });
        }, true);
    });
    loadOutbox();

    // kit 142: schedule (model DurgCms/ReportSchedule, cron hourly)
    mapDataToFormUI({ 'frm_schedule': '/api/durgcms/schedule/get' }).done(function () { formatTokenizersUI(); $('.selectpicker').selectpicker('refresh'); });
    $('#dr_schedule_save').click(function () {
        saveFormToEndpoint('/api/durgcms/schedule/set', 'frm_schedule', function () {
            $('#dr_schedule_msg').text('{{ lang._("Saved. The schedule is checked every hour.") }}');
        }, true);
    });
    $('#dr_print').click(function () { window.print(); });
    $('#dr_csv').click(function () {
        if (!last) { return; }
        var blob = new Blob([csv(last)], { type: 'text/csv' }), a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = 'durg-fw-security-report-' + (last.period_days || 1) + 'd-' + (last.generated || '').slice(0, 10) + '.csv';
        document.body.appendChild(a); a.click(); a.remove();
    });
    // kit 141: the report data exactly as fingerprinted (sha256 of the file = the fingerprint in the system log)
    $('#dr_json').click(function () {
        if (!text) { return; }
        var blob = new Blob([text], { type: 'application/json' }), a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = 'durg-fw-security-report-' + (last.period_days || 1) + 'd-' + (last.generated || '').slice(0, 10) + '.json';
        document.body.appendChild(a); a.click(); a.remove();
    });
    load();
});
</script>

<div class="content-box" style="padding: 12px 16px;">
    <div id="dr_toolbar" class="form-inline" style="margin-bottom: 8px;">
        <label for="dr_days">{{ lang._('Period') }}</label>
        <select id="dr_days" class="form-control">
            <option value="1">{{ lang._('Last 24 hours') }}</option>
            <option value="7">{{ lang._('Last 7 days') }}</option>
            <option value="30">{{ lang._('Last 30 days') }}</option>
            <option value="custom">{{ lang._('Custom range') }}</option>
        </select>
        <span class="dr-custom" style="display:none;">
            <input type="date" id="dr_from" class="form-control"/> <input type="date" id="dr_to" class="form-control"/>
            <button id="dr_make" class="btn btn-primary" type="button">{{ lang._('Make report') }}</button>
        </span>
        <button id="dr_print" class="btn btn-default" type="button"><i class="fa fa-print"></i> {{ lang._('Print') }}</button>
        <button id="dr_csv" class="btn btn-default" type="button"><i class="fa fa-download"></i> {{ lang._('Save as CSV') }}</button>
        <button id="dr_json" class="btn btn-default" type="button"><i class="fa fa-download"></i> {{ lang._('Save report data (JSON)') }}</button>
        <span id="dr_busy" style="display:none;"><i class="fa fa-spinner fa-pulse"></i> {{ lang._('Collecting...') }}</span>
    </div>
    <h2 id="dr_title">{{ lang._('Security report') }}</h2>
    <p class="dr-help">{{ lang._('From the logs of this firewall. The IDS log is read for the whole period (at most its newest 512 MB); events in logs that were rotated or compressed are not counted. The fingerprint is the SHA-256 of the report data: it is written to the system log with your user name, and a saved JSON file with the same SHA-256 is unchanged.') }}</p>
    <div id="dr_report"></div>
</div>

<div class="content-box dr-noprint" style="padding: 12px 16px; margin-top: 16px;">
    <h3>{{ lang._('Report archive') }}</h3>
    <p class="dr-help">{{ lang._('The newest 30 reports (made here or by the schedule). Each is stored exactly as fingerprinted: the SHA-256 of a downloaded file equals the value below and the line in the system log.') }}</p>
    <table id="dr_archive" class="table table-condensed table-striped">
        <thead><tr><th>{{ lang._('Made (UTC)') }}</th><th>{{ lang._('Period') }}</th><th>{{ lang._('By') }}</th><th>{{ lang._('User') }}</th><th>{{ lang._('Fingerprint (SHA-256)') }}</th><th></th></tr></thead>
        <tbody></tbody>
    </table>
    <div id="dr_mail_msg" class="dr-help"></div>
    <div id="dr_outbox" class="dr-help"></div>
</div>

<div class="content-box dr-noprint" style="padding: 12px 16px; margin-top: 16px;">
    <h3>{{ lang._('Schedule and e-mail') }}</h3>
    <div class="form-inline" style="margin-bottom: 8px;">
        <label for="dr_provider">{{ lang._('Provider') }}</label>
        <select id="dr_provider" class="form-control">
            <option value="">{{ lang._('Other / own mail server (enter below)') }}</option>
            <option value="gmail">Gmail / Google Workspace</option>
            <option value="m365">Microsoft 365</option>
            <option value="outlook">Outlook.com</option>
            <option value="yahoo">Yahoo Mail</option>
            <option value="zoho">Zoho Mail</option>
            <option value="zohoin">Zoho Mail (India)</option>
        </select>
        <span class="dr-help">{{ lang._('Fills in server, port and encryption. Use an app password where the provider has two-step sign-in. Microsoft 365: SMTP sign-in must be allowed for the mailbox; where the organisation has switched it off, use its SMTP relay as "own mail server".') }}</span>
    </div>
    {{ partial("layout_partials/base_form",['fields':formSchedule,'id':'frm_schedule'])}}
    <button id="dr_schedule_save" class="btn btn-primary" type="button">{{ lang._('Save') }}</button>
    <button id="dr_mailtest" class="btn btn-default" type="button"><i class="fa fa-envelope"></i> {{ lang._('Save and send test e-mail') }}</button>
    <span id="dr_schedule_msg" class="dr-help"></span>
</div>
