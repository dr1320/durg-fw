{#
 # Copyright (C) 2026 DURG Networks
 # All rights reserved. BSD 2-Clause.
 #
 # Rule assistant (phase 3). The draft is model output that has passed the
 # strict validator; it is still shown as TEXT only (.text()), and creating it
 # makes a DISABLED rule that an administrator enables in Firewall: Rules.
 #}

<script>
    $(document).ready(function () {
        let draftId = null;
        let companionId = null;

        function ruleTable(tbl, r) {
            tbl.empty();
            tbl.append(row('{{ lang._('Action') }}', r.action));
            tbl.append(row('{{ lang._('Interface / direction') }}', r.interface + ' / ' + r.direction));
            tbl.append(row('{{ lang._('IP version / protocol') }}', r.ipprotocol + ' / ' + r.protocol));
            tbl.append(row('{{ lang._('Source') }}', r.source_net + (r.source_port ? ' port ' + r.source_port : '')));
            tbl.append(row('{{ lang._('Destination') }}', r.destination_net + (r.destination_port ? ' port ' + r.destination_port : '')));
            tbl.append(row('{{ lang._('Log') }}', r.log ? 'yes' : 'no'));
            tbl.append(row('{{ lang._('Description') }}', 'DURG AI draft: ' + r.description));
        }

        function row(label, value) {
            return $('<tr/>').append($('<th style="width: 14em"/>').text(label), $('<td/>').text(value));
        }

        function list(target, items, cls) {
            target.empty();
            (items || []).forEach(function (t) {
                target.append($('<div class="alert ' + cls + '" style="margin-bottom: 6px"/>').text(t));
            });
        }

        $('#btn-draft').on('click', function () {
            const req = $('#rule-request').val();
            $('#btn-draft').prop('disabled', true);
            $('#draft-spinner').show();
            $('#draft-result').hide();
            draftId = null;
            companionId = null;
            $('#companion-box').hide();
            ajaxCall('/api/durgai/tools/draft', {request: req}, function (data) {
                $('#btn-draft').prop('disabled', false);
                $('#draft-spinner').hide();
                $('#draft-result').show();
                const tbl = $('#draft-table').empty();
                list($('#draft-questions'), data.questions, 'alert-info');
                if (!data || data.status !== 'ok') {
                    $('#draft-message').text((data && data.message) ? data.message : 'error').show();
                    $('#draft-warnings').empty();
                    $('#btn-create').hide();
                    return;
                }
                $('#draft-message').hide();
                draftId = data.id;
                ruleTable(tbl, data.rule);
                $('#draft-explanation').text(data.explanation || '');
                list($('#draft-notes'), data.notes, 'alert-info');
                list($('#draft-warnings'), data.warnings, 'alert-warning');
                if (data.companion && data.companion.rule) {
                    companionId = data.companion.id;
                    ruleTable($('#companion-table'), data.companion.rule);
                    list($('#companion-warnings'), data.companion.warnings, 'alert-warning');
                    $('#companion-box').show();
                }
                $('#btn-create').text(companionId ? '{{ lang._('Create both rules (disabled)') }}' : '{{ lang._('Create disabled rule') }}').show();
            });
        });

        $('#btn-create').on('click', function () {
            if (!draftId) {
                return;
            }
            BootstrapDialog.confirm({
                title: '{{ lang._('Create rule') }}',
                message: '{{ lang._('Create the rule(s) DISABLED? You enable them in Firewall: Rules after checking them. The approval is logged with your user name.') }}',
                type: BootstrapDialog.TYPE_WARNING,
                btnOKLabel: '{{ lang._('Create disabled rule') }}',
                callback: function (ok) {
                    if (!ok) {
                        return;
                    }
                    function done(data) {
                        BootstrapDialog.show({
                            type: (data && data.status === 'ok') ? BootstrapDialog.TYPE_SUCCESS : BootstrapDialog.TYPE_DANGER,
                            title: (data && data.status === 'ok') ? '{{ lang._('Rule created (disabled)') }}' : '{{ lang._('Not created') }}',
                            message: $('<div/>').text((data && data.message) ? data.message : 'error')
                        });
                        $('#btn-create').hide();
                    }
                    // the allow rule first, then the block-the-rest rule: it must sit BELOW the allow rule
                    ajaxCall('/api/durgai/suggestions/approve/' + encodeURIComponent(draftId), {}, function (data) {
                        if (!companionId || !data || data.status !== 'ok') {
                            done(data);
                            return;
                        }
                        ajaxCall('/api/durgai/suggestions/approve/' + encodeURIComponent(companionId), {}, function (d2) {
                            if (d2 && d2.status === 'ok') {
                                d2.message = '{{ lang._('Both rules were created disabled: the allow rule, and below it the rule that blocks the rest.') }}';
                            }
                            done(d2);
                        });
                    });
                }
            });
        });
    });
</script>

<div class="content-box" style="padding: 1em">
    <p>{{ lang._('Describe one firewall rule in plain language, for example: "block the guest VLAN from reaching the LAN" or "allow the backup server 10.20.1.5 to reach the NAS on port 873". The model drafts it, the draft is checked against your interfaces and aliases, and you decide whether to create it - always disabled.') }}</p>
    <textarea id="rule-request" class="form-control" rows="3" maxlength="1000" style="width: 100%"></textarea>
    <br/>
    <button class="btn btn-primary" id="btn-draft" type="button">{{ lang._('Draft rule') }}</button>
    <span id="draft-spinner" style="display: none"><i class="fa fa-spinner fa-pulse"></i> {{ lang._('The model is drafting (up to two minutes on CPU)...') }}</span>
</div>

<div class="content-box" id="draft-result" style="display: none; padding: 1em">
    <div class="alert alert-danger" id="draft-message" style="display: none"></div>
    <div id="draft-questions"></div>
    <table class="table table-condensed" id="draft-table"></table>
    <h5>{{ lang._('What it does (model explanation - check the table, not this text)') }}</h5>
    <p id="draft-explanation"></p>
    <div id="draft-notes"></div>
    <div id="draft-warnings"></div>
    <div id="companion-box" style="display: none">
        <h5>{{ lang._('Second rule, below the first: blocks the rest (the request says "only")') }}</h5>
        <table class="table table-condensed" id="companion-table"></table>
        <div id="companion-warnings"></div>
    </div>
    <button class="btn btn-warning" id="btn-create" type="button" style="display: none">{{ lang._('Create disabled rule') }}</button>
</div>
