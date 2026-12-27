{#
 # DURG-FW kit .47: System: DURG-CMS
 # Enrollment with the DURG-CMS central management. Every button runs durg-cms-enroll
 # (the console command) through configd; nothing here changes the configuration itself.
 #}
<style>
    .durgcms-kv td:first-child { width: 30%; font-weight: 600; }
    .durgcms-out { white-space: pre-wrap; max-height: 360px; overflow: auto; }
    .durgcms-help { color: #888; font-size: 90%; }
    #durgcms_wg_fields { display: none; }
</style>

<script>
$(function () {
    'use strict';

    function esc(s) { return $('<div/>').text(s == null ? '' : String(s)).html(); }

    function showResult(title, r, after) {
        var ok = r && r.status === 'ok';
        BootstrapDialog.show({
            type: ok ? BootstrapDialog.TYPE_SUCCESS : BootstrapDialog.TYPE_DANGER,
            title: title + (ok ? '' : ' - ' + '{{ lang._("failed") }}'),
            message: '<pre class="durgcms-out">' + esc((r && r.output) || '') + '</pre>' +
                (ok && r.file ? '<p><b>' + '{{ lang._("The enrollment file is downloaded when you close this window (once; it is then deleted from this firewall).") }}' + '</b></p>' : ''),
            buttons: [{ label: (ok && r.file) ? '{{ lang._("Close and download") }}' : '{{ lang._("Close") }}',
                action: function (d) { d.close(); if (after) { after(); } } }]
        });
    }

    function busy(on) {
        $('.durgcms-btn').prop('disabled', on);
        $('#durgcms_busy').toggle(on);
    }

    function selectedIfaces(sel) {
        var v = $(sel).val();
        return v ? v : [];
    }

    function download(name) {
        busy(true);
        ajaxCall('/api/durgcms/enroll/download', { name: name }, function (r) {
            busy(false);
            if (!r || r.status !== 'ok') { showResult('{{ lang._("Download") }}', r); return; }
            var bin = atob(r.data), buf = new Uint8Array(bin.length);
            for (var i = 0; i < bin.length; i++) { buf[i] = bin.charCodeAt(i); }
            var a = document.createElement('a');
            a.href = URL.createObjectURL(new Blob([buf], { type: 'application/octet-stream' }));
            a.download = r.name;
            document.body.appendChild(a); a.click(); a.remove();
            BootstrapDialog.show({
                type: BootstrapDialog.TYPE_INFO,
                title: '{{ lang._("Enrollment file downloaded") }}',
                message: esc(r.name) + '<br/>SHA-256: <code>' + esc(r.sha256) + '</code><br/><br/>' +
                    '{{ lang._("The file was deleted from this firewall. Import it on the DURG-CMS host (durgctl enroll-import FILE) and compare the first 16 hex digits of the SHA-256 there. If the download failed, use Renew to make a new file.") }}'
            });
            loadStatus();
        });
    }

    var durgcmsPrefilled = false;
    function loadStatus() {
        $('#durgcms_status').html('<i class="fa fa-spinner fa-pulse"></i>');
        ajaxGet('/api/durgcms/enroll/status', {}, function (r) {
            if (!r || !r.data) { $('#durgcms_status').text('{{ lang._("Status not available.") }}'); return; }
            var d = r.data, rows = [];
            var state = { '0': '{{ lang._("not enrolled") }}', '1': '{{ lang._("enrolled") }}',
                'revoked': '{{ lang._("revoked") }}', 'nokey': '{{ lang._("enrolled, but no API key (renew)") }}' }[d.enrolled] || d.enrolled;
            rows.push(['{{ lang._("Enrollment") }}', state + (d.enrolled_at ? ' (' + d.enrolled_at + ')' : '')]);
            if (d.site_id) { rows.push(['{{ lang._("Site") }}', d.site_id + ' (' + d.site_type + '), ' + '{{ lang._("host") }} ' + d.hostname]); }
            rows.push(['{{ lang._("Tier") }}', d.tier + (d.group_exists === '1' ? ' - ' + d.group_privileges + ' {{ lang._("privileges") }}' + (d.group_matches_list === '1' ? '' : ' ({{ lang._("differs from the shipped list") }})') : '')]);
            if (d.tunnel_ip) { rows.push(['{{ lang._("Management address") }}', d.tunnel_ip]); }
            rows.push(['{{ lang._("DURG-CMS addresses") }}', d.cms_address ? (d.cms_address + ' - ' + '{{ lang._("rule on") }} ' + d.cms_interfaces + ', ' + (d.cms_ports === 'gui' ? '{{ lang._("web GUI/API") }}' : '{{ lang._("web GUI/API and SSH") }}')) : '{{ lang._("none (no access rule)") }}']);
            rows.push(['{{ lang._("Management tunnel") }}', d.wg_endpoint ? (d.wg_endpoint + ', ' + d.wg_net + ', {{ lang._("this unit") }}: ' + d.wg_pubkey) : '{{ lang._("none") }}']);
            if (d.user_exists === '1') {
                rows.push(['{{ lang._("API user") }}', d.user + (d.user_disabled === '1' ? ' ({{ lang._("disabled") }})' : '') + ', {{ lang._("expires") }} ' + (d.user_expires || '-') + ', ' + d.api_keys + ' {{ lang._("key(s)") }}']);
            }
            var cert = d.cert_installed === '1' ? ((d.cert_ok === '1' ? 'OK' : '{{ lang._("FAILS ITS CHECKS") }}') + ' - ' + (d.cert_subject || '') + ', {{ lang._("expires") }} ' + (d.cert_expires || '') + '<br/><code>' + esc(d.cert_sha256 || '') + '</code>') : '{{ lang._("none installed - enrollment is refused until one is installed") }}';
            rows.push(['{{ lang._("Enrollment certificate") }}', cert]);
            var probs = [].concat(d.cert_problem || []);
            if (probs.length) { rows.push(['', '<span class="text-danger">' + probs.map(esc).join('<br/>') + '</span>']); }
            var html = '<table class="table table-condensed durgcms-kv">';
            rows.forEach(function (x) { html += '<tr><td>' + esc(x[0]) + '</td><td>' + (x[0] === '{{ lang._("Enrollment certificate") }}' || x[0] === '' ? x[1] : esc(x[1])) + '</td></tr>'; });
            html += '</table>';
            $('#durgcms_status').html(html);
            $('#durgcms_status_text').text(r.text || '');

            // waiting enrollment files
            var ob = r.outbox || [];
            if (ob.length) {
                var t = '<table class="table table-condensed"><tr><th>{{ lang._("File") }}</th><th>{{ lang._("Created") }}</th><th>{{ lang._("Deleted automatically") }}</th><th>SHA-256 (16)</th><th></th></tr>';
                ob.forEach(function (f) {
                    t += '<tr><td>' + esc(f.name) + '</td><td>' + esc(f.created) + '</td><td>' + esc(f.expires) + '</td><td><code>' + esc(f.sha256_16) + '</code></td>' +
                        '<td><button class="btn btn-xs btn-primary durgcms-btn durgcms-dl" data-name="' + esc(f.name) + '"><i class="fa fa-download"></i> {{ lang._("Download") }}</button></td></tr>';
                });
                $('#durgcms_outbox').html(t + '</table>');
            } else {
                $('#durgcms_outbox').html('<span class="durgcms-help">{{ lang._("No enrollment file is waiting.") }}</span>');
            }

            // prefill the forms with the current values: once, when the page opens. A status refresh
            // after an action must never overwrite what the user has chosen since (e.g. the tier).
            if (!durgcmsPrefilled && !$('#durgcms_form_touched').val()) {
                durgcmsPrefilled = true;
                $('#cms_address, #acc_cms_address').val((d.cms_address || d.build_cms_address || '').split(',').join(', '));
                $('#tier').val(d.tier || 'manage');
                $('#cms_ports, #acc_cms_ports').val(d.cms_ports || 'gui+ssh');
                if (d.tunnel_ip) { $('#tunnel_ip').val(d.tunnel_ip); }
                if (d.site_type) { $('#site_type').val(d.site_type); }
                var ifs = (d.cms_interfaces || 'wan').split(',');
                $('#cms_interfaces, #acc_cms_interfaces').val(ifs);
                if (d.wg_endpoint || d.build_wg === '1') {
                    $('#wg').prop('checked', true); $('#durgcms_wg_fields').show();
                    $('#wg_endpoint').val(d.wg_endpoint || d.build_wg_endpoint || '');
                    $('#wg_net').val(d.wg_net || d.build_wg_net || '10.255.0.0/23');
                }
                $('#cms_interfaces, #acc_cms_interfaces, #tier, #cms_ports, #acc_cms_ports, #site_type').selectpicker('refresh');
            }
            var enrolled = (d.enrolled === '1' || d.enrolled === 'nokey');
            $('#durgcms_renew, #durgcms_revoke, #durgcms_access_save').prop('disabled', !enrolled);
            $('#durgcms_enroll').prop('disabled', d.cert_installed !== '1' && d.plaintext_allowed !== '1');
        });
    }

    // interfaces for the access rule
    ajaxGet('/api/durgcms/enroll/interfaces', {}, function (r) {
        var opts = '';
        ((r && r.interfaces) || []).forEach(function (i) {
            opts += '<option value="' + esc(i.key) + '">' + esc(i.descr) + ' (' + esc(i.key) + ')</option>';
        });
        $('#cms_interfaces, #acc_cms_interfaces').html(opts).selectpicker('refresh');
        loadStatus();
    });

    $('input, select, textarea').on('change', function () { $('#durgcms_form_touched').val('1'); });
    $('#wg').on('change', function () { $('#durgcms_wg_fields').toggle(this.checked); });
    $(document).on('click', '.durgcms-dl', function () { download($(this).data('name')); });

    // certificate: upload a file or paste the text
    $('#cert_file').on('change', function () {
        var f = this.files[0];
        if (!f) { return; }
        if (f.size > 20000) { showResult('{{ lang._("Certificate") }}', { status: 'failed', output: '{{ lang._("The file is too large for a certificate.") }}' }); return; }
        var rd = new FileReader();
        rd.onload = function () { $('#cert_pem').val(rd.result); };
        rd.readAsText(f);
    });
    $('#durgcms_cert_save').on('click', function () {
        busy(true);
        ajaxCall('/api/durgcms/enroll/cert', { pem: $('#cert_pem').val(), fingerprint: $('#cert_fp').val() }, function (r) {
            busy(false);
            showResult('{{ lang._("Enrollment certificate") }}', r, function () { if (r.status === 'ok') { $('#cert_pem, #cert_fp').val(''); } loadStatus(); });
        });
    });

    $('#durgcms_enroll').on('click', function () {
        var data = {
            tunnel_ip: $('#tunnel_ip').val(), tier: $('#tier').val(), site_type: $('#site_type').val(),
            expires: $('#expires').val(), cms_address: $('#cms_address').val(),
            cms_interfaces: selectedIfaces('#cms_interfaces'), cms_ports: $('#cms_ports').val(),
            wg: $('#wg').is(':checked') ? '1' : '0', wg_hub_key: $('#wg_hub_key').val(),
            wg_endpoint: $('#wg_endpoint').val(), wg_net: $('#wg_net').val(),
            ignore_cert_mismatch: $('#ignore_cert_mismatch').is(':checked') ? '1' : '0', reason: $('#reason').val()
        };
        busy(true);
        ajaxCall('/api/durgcms/enroll/enroll', data, function (r) {
            busy(false);
            $('#durgcms_form_touched').val('');
            showResult('{{ lang._("Enroll") }}', r, function () { loadStatus(); if (r.status === 'ok' && r.file) { download(r.file); } });
        });
    });

    $('#durgcms_access_save').on('click', function () {
        busy(true);
        ajaxCall('/api/durgcms/enroll/update_access', {
            cms_address: $('#acc_cms_address').val(), cms_interfaces: selectedIfaces('#acc_cms_interfaces'),
            cms_ports: $('#acc_cms_ports').val(), reason: $('#reason').val()
        }, function (r) {
            busy(false);
            $('#durgcms_form_touched').val('');
            showResult('{{ lang._("DURG-CMS access") }}', r, loadStatus);
        });
    });

    $('#durgcms_renew').on('click', function () {
        BootstrapDialog.confirm({
            title: '{{ lang._("Renew") }}',
            message: '{{ lang._("A new API key and a new enrollment file are made. The old key stops working as soon as the new file exists: import the new file on DURG-CMS.") }}',
            type: BootstrapDialog.TYPE_WARNING,
            btnOKLabel: '{{ lang._("Renew") }}',
            callback: function (yes) {
                if (!yes) { return; }
                busy(true);
                ajaxCall('/api/durgcms/enroll/renew', { expires: $('#renew_expires').val(), reason: $('#reason').val(),
                    ignore_cert_mismatch: $('#ignore_cert_mismatch').is(':checked') ? '1' : '0' }, function (r) {
                    busy(false);
                    showResult('{{ lang._("Renew") }}', r, function () { loadStatus(); if (r.status === 'ok' && r.file) { download(r.file); } });
                });
            }
        });
    });

    $('#durgcms_revoke').on('click', function () {
        BootstrapDialog.confirm({
            title: '{{ lang._("Revoke the DURG-CMS enrollment") }}',
            message: '{{ lang._("DURG-CMS loses all access to this firewall: the API user is disabled, its keys are deleted, the DURG-CMS access rule and alias are removed and the management tunnel is switched off. Continue?") }}',
            type: BootstrapDialog.TYPE_DANGER,
            btnOKLabel: '{{ lang._("Revoke") }}',
            callback: function (yes) {
                if (!yes) { return; }
                busy(true);
                ajaxCall('/api/durgcms/enroll/revoke', { reason: $('#reason').val() }, function (r) {
                    busy(false);
                    showResult('{{ lang._("Revoke") }}', r, loadStatus);
                });
            }
        });
    });
});
</script>

<input type="hidden" id="durgcms_form_touched" value=""/>
<div class="content-box" style="padding: 1em;">
    <h3>{{ lang._('Status') }} <i id="durgcms_busy" class="fa fa-spinner fa-pulse" style="display:none"></i></h3>
    <div id="durgcms_status"></div>
    <details><summary class="durgcms-help">{{ lang._('Full status (durg-cms-enroll --status)') }}</summary><pre id="durgcms_status_text" class="durgcms-out"></pre></details>
    <h4>{{ lang._('Enrollment files waiting for download') }}</h4>
    <div id="durgcms_outbox"></div>
    <p class="durgcms-help">{{ lang._('An enrollment file holds this firewall\'s API key, encrypted to the DURG-CMS enrollment certificate. It can be downloaded once; then it is deleted here. A file not downloaded within 24 hours is deleted.') }}</p>
</div>

<div class="content-box" style="padding: 1em; margin-top: 1em;">
    <h3>{{ lang._('1. Enrollment certificate of your DURG-CMS') }}</h3>
    <p class="durgcms-help">{{ lang._('On the DURG-CMS host: durgctl enroll-keygen --show prints the certificate file (cms-enroll.crt) and its SHA-256 fingerprint. Upload the file or paste its text, and type the fingerprint you read on the DURG-CMS host: a certificate that does not match it is refused. Never upload cms-enroll.key.') }}</p>
    <table class="table table-condensed">
        <tr><td style="width:30%">{{ lang._('Certificate file (PEM)') }}</td><td><input type="file" id="cert_file" accept=".crt,.pem,.cer"/></td></tr>
        <tr><td>{{ lang._('or paste the certificate') }}</td><td><textarea id="cert_pem" rows="6" class="form-control" placeholder="-----BEGIN CERTIFICATE-----"></textarea></td></tr>
        <tr><td>{{ lang._('SHA-256 fingerprint') }}</td><td><input type="text" id="cert_fp" class="form-control" placeholder="AB:CD:...  (64 hex digits)"/></td></tr>
        <tr><td></td><td><button id="durgcms_cert_save" class="btn btn-primary durgcms-btn">{{ lang._('Check and install') }}</button></td></tr>
    </table>
</div>

<div class="content-box" style="padding: 1em; margin-top: 1em;">
    <h3>{{ lang._('2. Enroll') }}</h3>
    <table class="table table-condensed">
        <tr><td style="width:30%">{{ lang._('Management address of this firewall') }}</td><td><input type="text" id="tunnel_ip" class="form-control" placeholder="10.255.0.37"/><div class="durgcms-help">{{ lang._('The IPv4 address DURG-CMS uses to reach this firewall (with a tunnel: this unit\'s address inside the tunnel network). The web GUI certificate must name it, unless you tick the box below.') }}</div></td></tr>
        <tr><td>{{ lang._('Privilege tier') }}</td><td><select id="tier" class="selectpicker"><option value="manage">{{ lang._('Manage (54 privileges: DURG-CMS can configure)') }}</option><option value="monitor">{{ lang._('Monitor (6 privileges: read-mostly)') }}</option></select></td></tr>
        <tr><td>{{ lang._('Site type') }}</td><td><select id="site_type" class="selectpicker"><option value="closed">{{ lang._('Closed (reachable from DURG-CMS; API key valid 1 year)') }}</option><option value="isolated">{{ lang._('Isolated (visited by hand; API key valid 2 years)') }}</option></select></td></tr>
        <tr><td>{{ lang._('API key expiry (optional)') }}</td><td><input type="text" id="expires" class="form-control" placeholder="YYYY-MM-DD"/></td></tr>
        <tr><td>{{ lang._('DURG-CMS address(es)') }}</td><td><input type="text" id="cms_address" class="form-control" placeholder="203.0.113.10, 198.51.100.0/24, cms.example.org"/><div class="durgcms-help">{{ lang._('Where DURG-CMS connects from: IP addresses, networks or host names, comma separated. They become the firewall alias durg_cms; host names are resolved again automatically when they change.') }}</div></td></tr>
        <tr><td>{{ lang._('Allow DURG-CMS on') }}</td><td><select id="cms_interfaces" class="selectpicker" multiple="multiple" data-width="100%"></select></td></tr>
        <tr><td>{{ lang._('Ports opened to DURG-CMS') }}</td><td><select id="cms_ports" class="selectpicker"><option value="gui+ssh">{{ lang._('Web GUI/API and SSH') }}</option><option value="gui">{{ lang._('Web GUI/API only') }}</option></select><div class="durgcms-help">{{ lang._('An automatic rule, ahead of your own rules, from durg_cms to this firewall. SSH must still be enabled under System: Settings: Administration to be reachable.') }}</div></td></tr>
        <tr><td>{{ lang._('Management tunnel') }}</td><td><label><input type="checkbox" id="wg"/> {{ lang._('Connect to the DURG-CMS WireGuard hub') }}</label>
            <div id="durgcms_wg_fields">
                <input type="text" id="wg_hub_key" class="form-control" placeholder="{{ lang._('Hub public key (44 characters)') }}"/>
                <input type="text" id="wg_endpoint" class="form-control" placeholder="{{ lang._('Hub endpoint host:port') }}"/>
                <input type="text" id="wg_net" class="form-control" placeholder="10.255.0.0/23"/>
                <div class="durgcms-help">{{ lang._('This firewall makes its own key pair; its public key is shown after the enrollment and travels in the enrollment file.') }}</div>
            </div></td></tr>
        <tr><td>{{ lang._('Certificate check') }}</td><td><label><input type="checkbox" id="ignore_cert_mismatch"/> {{ lang._('Enroll even if the web GUI certificate does not name the management address (DURG-CMS pins the key). Only needed for a certificate from your own CA: the self-signed certificate of this firewall is replaced by one that names the address.') }}</label></td></tr>
        <tr><td>{{ lang._('Reason (logged)') }}</td><td><input type="text" id="reason" class="form-control" placeholder="{{ lang._('optional, e.g. ticket number') }}"/></td></tr>
        <tr><td></td><td><button id="durgcms_enroll" class="btn btn-primary durgcms-btn">{{ lang._('Enroll') }}</button></td></tr>
    </table>
</div>

<div class="content-box" style="padding: 1em; margin-top: 1em;">
    <h3>{{ lang._('3. DURG-CMS access (when DURG-CMS moves)') }}</h3>
    <p class="durgcms-help">{{ lang._('Changes only the alias durg_cms and the access rule; the API key and the enrollment stay as they are.') }}</p>
    <table class="table table-condensed">
        <tr><td style="width:30%">{{ lang._('DURG-CMS address(es)') }}</td><td><input type="text" id="acc_cms_address" class="form-control"/></td></tr>
        <tr><td>{{ lang._('Allow DURG-CMS on') }}</td><td><select id="acc_cms_interfaces" class="selectpicker" multiple="multiple" data-width="100%"></select></td></tr>
        <tr><td>{{ lang._('Ports') }}</td><td><select id="acc_cms_ports" class="selectpicker"><option value="gui+ssh">{{ lang._('Web GUI/API and SSH') }}</option><option value="gui">{{ lang._('Web GUI/API only') }}</option></select></td></tr>
        <tr><td></td><td><button id="durgcms_access_save" class="btn btn-primary durgcms-btn">{{ lang._('Apply') }}</button></td></tr>
    </table>
</div>

<div class="content-box" style="padding: 1em; margin-top: 1em;">
    <h3>{{ lang._('4. Renew or revoke') }}</h3>
    <table class="table table-condensed">
        <tr><td style="width:30%">{{ lang._('New expiry (optional)') }}</td><td><input type="text" id="renew_expires" class="form-control" placeholder="YYYY-MM-DD"/></td></tr>
        <tr><td></td><td>
            <button id="durgcms_renew" class="btn btn-warning durgcms-btn">{{ lang._('Renew API key') }}</button>
            <button id="durgcms_revoke" class="btn btn-danger durgcms-btn">{{ lang._('Revoke enrollment') }}</button>
        </td></tr>
    </table>
</div>
