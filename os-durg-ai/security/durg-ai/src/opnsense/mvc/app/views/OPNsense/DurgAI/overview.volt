{#
 # Copyright (C) 2026 DURG Networks
 # All rights reserved. BSD 2-Clause.
 #
 # AI: Overview (0.4) - one page with the state of every AI function. Read-only;
 # it needs only the view privilege (the test button needs the admin privilege,
 # the API refuses it otherwise). Every value is inserted with .text().
 #}

<style>
    .durgai-cards { display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 12px; }
    .durgai-card { flex: 1 1 260px; min-width: 240px; padding: 12px 14px; }
    .durgai-card h4 { margin: 0 0 8px 0; font-size: 1.05em; }
    .durgai-card .big { font-size: 1.8em; font-weight: 600; line-height: 1.2; }
    .durgai-card table { width: 100%; margin: 0; }
    .durgai-card th { font-weight: normal; opacity: .75; width: 55%; padding: 2px 0; }
    .durgai-card td { padding: 2px 0; }
    .durgai-bar { height: 8px; border-radius: 4px; background: rgba(127,127,127,.25); overflow: hidden; margin: 6px 0 2px; }
    .durgai-bar > div { height: 100%; background: #1a5fe0; width: 0; }
    #ov-eval-failbox table { table-layout: fixed; width: 100%; }
    #ov-eval-failbox td { word-break: break-word; vertical-align: top; }
    #ov-eval-failbox th:nth-child(1) { width: 28%; } #ov-eval-failbox th:nth-child(2) { width: 12%; }
</style>

<script>
    $(document).ready(function () {
        const KIND = {
            alert_group: '{{ lang._('Alert groups') }}', anomaly: '{{ lang._('Anomalies') }}',
            rule_draft: '{{ lang._('Rule drafts') }}', config_audit: '{{ lang._('Audit findings') }}',
            model_update: '{{ lang._('Model updates') }}'
        };

        function when(ts) {
            ts = parseInt(ts, 10);
            return ts > 0 ? new Date(ts * 1000).toLocaleString() : '{{ lang._('never') }}';
        }

        function rows(target, list) {
            const t = $(target).empty();
            list.forEach(function (r) {
                t.append($('<tr/>').append($('<th/>').text(r[0]), $('<td/>').text(r[1] === undefined || r[1] === null ? '-' : r[1])));
            });
        }

        function selected(field) {
            let v = '';
            $.each(field || {}, function (k, o) {
                if (o && o.selected == 1) {
                    v = o.value;
                }
            });
            return v;
        }

        function bar(target, done, total) {
            const pct = total > 0 ? Math.min(100, Math.round(100 * done / total)) : 0;
            $(target).css('width', pct + '%');
        }

        function load() {
            ajaxGet('/api/durgai/settings/get', {}, function (s) {
                const g = (s && s.durgai && s.durgai.general) ? s.durgai.general : {};
                const on = g.enabled == '1';
                $('#ov-state').text(on ? '{{ lang._('On') }}' : '{{ lang._('Off') }}');
                rows('#ov-general', [
                    ['{{ lang._('Mode') }}', selected(g.mode)],
                    ['{{ lang._('Language model') }}', selected(g.backend)],
                    ['{{ lang._('Explanations in') }}', selected(g.language)]
                ]);
                $('#ov-off').toggle(!on);
            });
            ajaxGet('/api/durgai/service/status', {}, function (d) {
                $('#ov-service').text(d && d.status ? d.status : '-');
            });
            ajaxGet('/api/durgai/tools/status', {}, function (d) {
                const m = (d && d.model) ? d.model : '';
                const name = (m.match(/language model:\s*(.*)/) || [])[1] || '{{ lang._('none loaded') }}';
                const sha = (m.match(/sha256:\s*([0-9a-f]{12})/) || [])[1] || '';
                const scorer = (m.match(/anomaly scorer:\s*(.*)/) || [])[1] || '-';
                rows('#ov-model', [
                    ['{{ lang._('Language model') }}', name],
                    ['{{ lang._('SHA-256') }}', sha ? sha + '...' : '-'],
                    ['{{ lang._('Signed scorer pack') }}', scorer]
                ]);
                const a = (d && d.anomaly) ? d.anomaly : {};
                const b = (d && d.baseline) ? d.baseline : {};
                const learned = parseInt(b.learned_days || 0, 10), need = parseInt(b.baseline_days || 30, 10);
                $('#ov-baseline').text(learned + ' / ' + need + ' {{ lang._('days') }}');
                bar('#ov-baseline-bar', learned, need);
                rows('#ov-anomaly', [
                    ['{{ lang._('Anomaly detection') }}', a.enabled ? '{{ lang._('on') }}' : '{{ lang._('off') }}'],
                    ['{{ lang._('Detectors still learning') }}', (a.learning_days_left !== undefined ? a.learning_days_left + ' {{ lang._('days') }}' : '-')],
                    ['{{ lang._('Behaviour model') }}', b.phase || '-'],
                    ['{{ lang._('Last run') }}', when(a.last_run)],
                    ['{{ lang._('Events (flow / dns / tls)') }}', a.events_seen ? [a.events_seen.flow, a.events_seen.dns, a.events_seen.tls].join(' / ') : '-']
                ]);
            });
            ajaxGet('/api/durgai/suggestions/summary', {}, function (d) {
                if (!d || d.status !== 'ok') {
                    $('#ov-pending').text('-');
                    return;
                }
                $('#ov-pending').text(d.pending);
                const list = [];
                $.each(KIND, function (k, label) {
                    list.push([label, (d.pending_by_kind || {})[k] || 0]);
                });
                list.push(['{{ lang._('Active AI blocks') }}', d.active_blocks]);
                rows('#ov-suggestions', list);
                rows('#ov-runs', [
                    ['{{ lang._('Last alert triage') }}', when(d.last_triage)],
                    ['{{ lang._('Last configuration audit') }}', when(d.last_audit)],
                    ['{{ lang._('Open audit findings') }}', d.audit_open || 0]
                ]);
            });
            ajaxGet('/api/durgai/tools/evalstatus', {}, function (d) {
                if (!d || !d.status || d.status === 'none' || d.status === 'error') {
                    $('#ov-eval').text('{{ lang._('not run yet') }}');
                    rows('#ov-eval-detail', []);
                    return;
                }
                const pct = d.total ? Math.round(100 * d.passed / Math.max(d.done, 1)) : 0;
                $('#ov-eval').text(d.status === 'running'
                    ? '{{ lang._('running') }} ' + d.done + ' / ' + d.total
                    : pct + ' %');
                bar('#ov-eval-bar', d.status === 'running' ? d.done : d.passed, d.total);
                rows('#ov-eval-detail', [
                    ['{{ lang._('Correct (model + intent check)') }}', d.passed + ' / ' + d.done],
                    ['{{ lang._('Correct (model alone)') }}', d.passed_model_only + ' / ' + d.done],
                    ['{{ lang._('Allow-only requests with a block-the-rest rule') }}', d.companion_ok + ' / ' + d.companion_expected],
                    ['{{ lang._('Average time per draft') }}', d.avg_seconds + ' s'],
                    ['{{ lang._('Model') }}', d.model],
                    ['{{ lang._('Finished') }}', d.finished ? when(d.finished) : '-']
                ]);
                const f = $('#ov-eval-failures').empty();
                (d.failures || []).forEach(function (x) {
                    f.append($('<tr/>').append(
                        $('<td/>').text(x.request),
                        $('<td/>').text((x.fields || []).join(', ')),
                        $('<td/>').text(x.got ? JSON.stringify(x.got) : '-'),
                        $('<td/>').text(JSON.stringify(x.expected))
                    ));
                });
                $('#ov-eval-failbox').toggle((d.failures || []).length > 0);
                if (d.status === 'running') {
                    setTimeout(load, 15000);
                }
            });
        }

        $('#btn-eval').on('click', function () {
            BootstrapDialog.confirm({
                title: '{{ lang._('Test the rule assistant') }}',
                message: '{{ lang._('Run the fixed set of test requests through the model? It takes about 15-20 minutes on CPU and uses the AI cores. It uses a fixed test network, stores nothing and changes no rules.') }}',
                type: BootstrapDialog.TYPE_INFO,
                btnOKLabel: '{{ lang._('Start test') }}',
                callback: function (ok) {
                    if (!ok) {
                        return;
                    }
                    ajaxCall('/api/durgai/tools/eval', {}, function (d) {
                        if (!d || d.status !== 'ok') {
                            BootstrapDialog.alert($('<div/>').text((d && d.message) ? d.message : '{{ lang._('Not started (needs the AI admin privilege)') }}'));
                        }
                        setTimeout(load, 3000);
                    });
                }
            });
        });

        load();
    });
</script>

<div class="alert alert-warning" id="ov-off" style="display: none">
    {{ lang._('The AI assistant is off. Turn it on in AI: Settings.') }}
</div>

<div class="durgai-cards">
    <div class="content-box durgai-card">
        <h4><i class="fa fa-power-off fa-fw"></i> {{ lang._('Assistant') }}</h4>
        <div class="big" id="ov-state">-</div>
        <table class="table table-condensed"><tbody id="ov-general"></tbody></table>
        <table class="table table-condensed"><tbody><tr><th>{{ lang._('Service') }}</th><td id="ov-service">-</td></tr></tbody></table>
    </div>
    <div class="content-box durgai-card">
        <h4><i class="fa fa-microchip fa-fw"></i> {{ lang._('Model') }}</h4>
        <table class="table table-condensed"><tbody id="ov-model"></tbody></table>
        <p class="text-muted" style="margin: 6px 0 0">{{ lang._('Runs only on this unit, in an isolated jail. No data leaves the firewall.') }}</p>
    </div>
    <div class="content-box durgai-card">
        <h4><i class="fa fa-lightbulb-o fa-fw"></i> {{ lang._('Suggestions waiting') }}</h4>
        <div class="big"><a href="/ui/durgai/index/suggestions" id="ov-pending">-</a></div>
        <table class="table table-condensed"><tbody id="ov-suggestions"></tbody></table>
    </div>
</div>

<div class="durgai-cards">
    <div class="content-box durgai-card">
        <h4><i class="fa fa-line-chart fa-fw"></i> {{ lang._('Behaviour baseline') }}</h4>
        <div class="big" id="ov-baseline">-</div>
        <div class="durgai-bar"><div id="ov-baseline-bar"></div></div>
        <table class="table table-condensed"><tbody id="ov-anomaly"></tbody></table>
    </div>
    <div class="content-box durgai-card">
        <h4><i class="fa fa-check-square-o fa-fw"></i> {{ lang._('Triage and audit') }}</h4>
        <table class="table table-condensed"><tbody id="ov-runs"></tbody></table>
        <p style="margin: 8px 0 0">
            <a class="btn btn-default btn-xs" href="/ui/durgai/index/suggestions">{{ lang._('Open suggestions') }}</a>
            <a class="btn btn-default btn-xs" href="/ui/durgai/index/assistant">{{ lang._('Rule assistant') }}</a>
        </p>
    </div>
    <div class="content-box durgai-card">
        <h4><i class="fa fa-flask fa-fw"></i> {{ lang._('Rule assistant accuracy') }}</h4>
        <div class="big" id="ov-eval">-</div>
        <div class="durgai-bar"><div id="ov-eval-bar"></div></div>
        <table class="table table-condensed"><tbody id="ov-eval-detail"></tbody></table>
        <button class="btn btn-default btn-xs" id="btn-eval" type="button"><i class="fa fa-play fa-fw"></i> {{ lang._('Run test') }}</button>
    </div>
</div>

<div class="content-box" id="ov-eval-failbox" style="display: none; padding: 1em">
    <h4>{{ lang._('Test requests that did not give the expected rule') }}</h4>
    <table class="table table-condensed table-striped">
        <thead><tr><th>{{ lang._('Request') }}</th><th>{{ lang._('Wrong fields') }}</th><th>{{ lang._('Draft') }}</th><th>{{ lang._('Expected') }}</th></tr></thead>
        <tbody id="ov-eval-failures"></tbody>
    </table>
</div>
