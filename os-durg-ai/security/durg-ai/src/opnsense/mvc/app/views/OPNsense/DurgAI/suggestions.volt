{#
 # Copyright (C) 2026 DURG Networks
 # All rights reserved. BSD 2-Clause.
 #
 # Everything shown here can contain attacker-influenced text (signature
 # names, DNS names, User-Agents, model output). It is ALWAYS inserted with
 # .text() or escaped with esc() - never as HTML.
 #}

<script>
    function esc(v) {
        return $('<div/>').text(v === undefined || v === null ? '' : String(v)).html();
    }

    $(document).ready(function () {
        const grid = $("#grid-suggestions").UIBootgrid({
            search: '/api/durgai/suggestions/search',
            options: {
                rowCount: [20, 50, 100],
                requestHandler: function (request) {
                    request.kind = $('#filter-kind').val();
                    request.status = $('#filter-status').val();
                    return request;
                },
                formatters: {
                    text: function (column, row) {
                        return esc(row[column.id]);
                    },
                    time: function (column, row) {
                        const d = new Date(parseInt(row.time, 10) * 1000);
                        return esc(isNaN(d) ? '' : d.toLocaleString());
                    },
                    severity: function (column, row) {
                        const cls = {1: 'danger', 2: 'warning', 3: 'info'}[row.severity] || 'default';
                        return '<span class="label label-' + cls + '">' + esc(row.severity) + '</span>';
                    },
                    commands: function (column, row) {
                        const id = esc(row.id);
                        let html = '<button type="button" class="btn btn-xs btn-default command-show" data-row-id="' + id +
                            '" title="{{ lang._('Details') }}"><span class="fa fa-fw fa-search"></span></button> ';
                        if (row.status === 'pending' && row.action) {
                            html += '<button type="button" class="btn btn-xs btn-success command-approve" data-row-id="' + id +
                                '" title="{{ lang._('Approve') }}"><span class="fa fa-fw fa-check"></span></button> ';
                        } else if (row.status === 'pending') {
                            html += '<button type="button" class="btn btn-xs btn-default command-approve" data-row-id="' + id +
                                '" title="{{ lang._('Acknowledge') }}"><span class="fa fa-fw fa-eye"></span></button> ';
                        }
                        if (row.status === 'pending') {
                            html += '<button type="button" class="btn btn-xs btn-danger command-reject" data-row-id="' + id +
                                '" title="{{ lang._('Reject') }}"><span class="fa fa-fw fa-times"></span></button>';
                        }
                        return html;
                    }
                }
            }
        });

        grid.on('loaded.rs.jquery.bootgrid', function () {
            grid.find('.command-show').on('click', function () {
                showDetails($(this).data('row-id'));
            });
            grid.find('.command-approve').on('click', function () {
                decide('approve', $(this).data('row-id'));
            });
            grid.find('.command-reject').on('click', function () {
                decide('reject', $(this).data('row-id'));
            });
        });

        $('#filter-kind, #filter-status').on('change', function () {
            $('#grid-suggestions').bootgrid('reload');
        });

        $('#btn-audit').on('click', function () {
            $('#btn-audit').prop('disabled', true);
            ajaxCall('/api/durgai/tools/audit', {}, function (data) {
                $('#btn-audit').prop('disabled', false);
                $('#tool-status').text((data && data.status === 'ok')
                    ? '{{ lang._('Audit done: open findings') }} ' + data.findings
                    : ((data && data.message) ? data.message : 'error'));
                $('#grid-suggestions').bootgrid('reload');
            });
        });

        function baselineAction(verb, question) {
            BootstrapDialog.confirm({
                title: verb === 'rebaseline' ? '{{ lang._('Re-baseline') }}' : '{{ lang._('Roll back model') }}',
                message: question,
                type: BootstrapDialog.TYPE_WARNING,
                callback: function (ok) {
                    if (!ok) {
                        return;
                    }
                    ajaxCall('/api/durgai/tools/' + verb, {}, function (data) {
                        $('#tool-status').text((data && data.message) ? data.message : 'error');
                    });
                }
            });
        }
        $('#btn-rebaseline').on('click', function () {
            baselineAction('rebaseline', '{{ lang._('Use this after a PLANNED change (new site, new application). The current model keeps working; a new one is learned from traffic after now. Do not use it to silence alerts you have not investigated.') }}');
        });
        $('#btn-rollback').on('click', function () {
            baselineAction('rollback', '{{ lang._('Return to the previous baseline model version?') }}');
        });

        ajaxGet('/api/durgai/tools/status', {}, function (data) {
            const a = (data && data.anomaly) ? data.anomaly : {};
            const b = (data && data.baseline) ? data.baseline : {};
            let txt = '';
            if (a.enabled) {
                txt += '{{ lang._('Anomaly detection') }}: ' + (a.learning_days_left > 0
                    ? '{{ lang._('learning') }}, ' + a.learning_days_left + ' {{ lang._('days left') }}'
                    : '{{ lang._('active') }}') + '; {{ lang._('model') }}: ' + (a.scorer || '-') + '. ';
                if (b.phase === 'learning') {
                    txt += '{{ lang._('Baseline') }}: ' + b.learned_days + '/' + b.baseline_days + ' {{ lang._('days learned') }}. ';
                } else if (b.phase === 'active' && b.last_drift && b.last_drift.psi_max !== undefined) {
                    txt += '{{ lang._('Drift') }}: PSI ' + b.last_drift.psi_max + ', {{ lang._('alerts') }} ' +
                        (b.last_drift.alert_ratio || 0) + 'x {{ lang._('expected') }}. ';
                }
            }
            $('#tool-status').text(txt);
            $('#tool-hints').empty();
            (a.hints || []).forEach(function (h) {
                $('#tool-hints').append($('<div class="alert alert-warning" style="margin: 4px 0"/>').text(h));
            });
        });

        function showDetails(id) {
            ajaxGet('/api/durgai/suggestions/get/' + encodeURIComponent(id), {}, function (data) {
                const s = (data && data.item) ? data.item : {};
                $('#dlg-title').text(s.title || '');
                $('#dlg-kind').text(s.kind || '');
                $('#dlg-source').text(s.source || '');
                $('#dlg-score').text(s.score === undefined ? '' : s.score);
                $('#dlg-status').text((s.status || '') + (s.decided_by ? ' (' + s.decided_by + ')' : ''));
                $('#dlg-explanation').text(s.explanation || '{{ lang._('No explanation (model off or not yet run).') }}');
                $('#dlg-action').text(s.action ? JSON.stringify(s.action, null, 2) : '{{ lang._('none') }}');
                $('#dlg-facts').text(JSON.stringify(s.facts || {}, null, 2));
                $('#dlg-details').modal('show');
            });
        }

        function decide(verb, id) {
            const question = verb === 'approve'
                ? '{{ lang._('Approve this suggestion? Any action it carries is applied now (a rule draft is created DISABLED). It is logged with your user name.') }}'
                : '{{ lang._('Reject this suggestion? For an audit finding this records that you accept the risk.') }}';
            BootstrapDialog.confirm({
                title: verb === 'approve' ? '{{ lang._('Approve') }}' : '{{ lang._('Reject') }}',
                message: question,
                type: verb === 'approve' ? BootstrapDialog.TYPE_WARNING : BootstrapDialog.TYPE_DEFAULT,
                btnOKLabel: verb === 'approve' ? '{{ lang._('Approve') }}' : '{{ lang._('Reject') }}',
                callback: function (ok) {
                    if (!ok) {
                        return;
                    }
                    ajaxCall('/api/durgai/suggestions/' + verb + '/' + encodeURIComponent(id), {}, function (data) {
                        if (!data || data.status !== 'ok') {
                            BootstrapDialog.show({
                                type: BootstrapDialog.TYPE_DANGER,
                                title: '{{ lang._('Not applied') }}',
                                message: $('<div/>').text((data && data.message) ? data.message : 'error')
                            });
                        }
                        $('#grid-suggestions').bootgrid('reload');
                    });
                }
            });
        }
    });
</script>

<div class="content-box" style="padding: 0.5em 1em">
    <div class="row">
        <div class="col-sm-3">
            <select id="filter-kind" class="form-control">
                <option value="">{{ lang._('All kinds') }}</option>
                <option value="alert_group">{{ lang._('IDS alerts') }}</option>
                <option value="anomaly">{{ lang._('Anomalies') }}</option>
                <option value="rule_draft">{{ lang._('Rule drafts') }}</option>
                <option value="config_audit">{{ lang._('Configuration audit') }}</option>
                <option value="model_update">{{ lang._('Model updates') }}</option>
            </select>
        </div>
        <div class="col-sm-3">
            <select id="filter-status" class="form-control">
                <option value="pending">{{ lang._('Pending') }}</option>
                <option value="">{{ lang._('Any status') }}</option>
                <option value="approved">{{ lang._('Approved') }}</option>
                <option value="rejected">{{ lang._('Rejected') }}</option>
                <option value="resolved">{{ lang._('Resolved') }}</option>
            </select>
        </div>
        <div class="col-sm-6 text-right">
            <button class="btn btn-default" id="btn-rebaseline" type="button" title="{{ lang._('After a planned change: learn a new baseline') }}"><i class="fa fa-refresh"></i> {{ lang._('Re-baseline') }}</button>
            <button class="btn btn-default" id="btn-rollback" type="button" title="{{ lang._('Return to the previous baseline model') }}"><i class="fa fa-undo"></i> {{ lang._('Roll back model') }}</button>
            <button class="btn btn-default" id="btn-audit" type="button"><i class="fa fa-check-square-o"></i> {{ lang._('Run audit now') }}</button>
        </div>
    </div>
    <div style="margin-top: 6px"><small id="tool-status"></small></div>
    <div id="tool-hints"></div>
</div>

<div class="content-box">
    <table id="grid-suggestions" class="table table-condensed table-hover table-striped">
        <thead>
        <tr>
            <th data-column-id="id" data-type="string" data-identifier="true" data-visible="false">ID</th>
            <th data-column-id="time" data-formatter="time" data-width="11em">{{ lang._('Time') }}</th>
            <th data-column-id="severity" data-formatter="severity" data-width="5em">{{ lang._('Sev.') }}</th>
            <th data-column-id="score" data-formatter="text" data-width="5em">{{ lang._('Score') }}</th>
            <th data-column-id="kind" data-formatter="text" data-width="8em">{{ lang._('Kind') }}</th>
            <th data-column-id="title" data-formatter="text">{{ lang._('Finding') }}</th>
            <th data-column-id="action" data-formatter="text" data-width="14em">{{ lang._('Proposed action') }}</th>
            <th data-column-id="source" data-formatter="text" data-width="6em">{{ lang._('Source') }}</th>
            <th data-column-id="status" data-formatter="text" data-width="7em">{{ lang._('Status') }}</th>
            <th data-column-id="commands" data-formatter="commands" data-sortable="false" data-width="8em">{{ lang._('Commands') }}</th>
        </tr>
        </thead>
        <tbody></tbody>
    </table>
</div>

<div class="modal fade" id="dlg-details" tabindex="-1" role="dialog">
    <div class="modal-dialog modal-lg" role="document">
        <div class="modal-content">
            <div class="modal-header">
                <button type="button" class="close" data-dismiss="modal">&times;</button>
                <h4 class="modal-title" id="dlg-title"></h4>
            </div>
            <div class="modal-body">
                <table class="table table-condensed">
                    <tr><th style="width: 12em">{{ lang._('Kind') }}</th><td id="dlg-kind"></td></tr>
                    <tr><th>{{ lang._('Source') }}</th><td id="dlg-source"></td></tr>
                    <tr><th>{{ lang._('Score') }}</th><td id="dlg-score"></td></tr>
                    <tr><th>{{ lang._('Status') }}</th><td id="dlg-status"></td></tr>
                </table>
                <h5>{{ lang._('Explanation / remediation (model text for alerts and anomalies is advisory only)') }}</h5>
                <pre id="dlg-explanation" style="white-space: pre-wrap"></pre>
                <h5>{{ lang._('Proposed action') }}</h5>
                <pre id="dlg-action"></pre>
                <h5>{{ lang._('Facts') }}</h5>
                <pre id="dlg-facts"></pre>
            </div>
        </div>
    </div>
</div>
