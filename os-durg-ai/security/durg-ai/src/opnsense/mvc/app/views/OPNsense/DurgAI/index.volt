{#
 # Copyright (C) 2026 DURG Networks
 # All rights reserved. BSD 2-Clause.
 #}

<script>
    $(document).ready(function () {
        mapDataToFormUI({'frm_settings': "/api/durgai/settings/get"}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
            updateServiceControlUI('durgai');
        });

        $("#reconfigureAct").SimpleActionButton({
            onPreAction: function () {
                const dfObj = new $.Deferred();
                saveFormToEndpoint("/api/durgai/settings/set", 'frm_settings', function () {
                    dfObj.resolve();
                }, true, function () {
                    dfObj.reject();
                });
                return dfObj;
            },
            onAction: function () {
                updateServiceControlUI('durgai');
            }
        });
    });
</script>

<div class="alert alert-info" role="alert">
    {{ lang._('The language model only writes explanations. Actions come from deterministic scoring or a signed bundle from your DURG AI server, and nothing is applied until an administrator approves it on the Suggestions page.') }}
</div>

<div class="content-box __mb">
    {{ partial("layout_partials/base_form", ['fields': settingsForm, 'id': 'frm_settings']) }}
</div>

<section class="page-content-main">
    <div class="content-box">
        <div class="col-md-12">
            <br/>
            <button class="btn btn-primary" id="reconfigureAct"
                    data-endpoint="/api/durgai/service/reconfigure"
                    data-label="{{ lang._('Apply') }}"
                    data-error-title="{{ lang._('Error applying DURG AI settings') }}"
                    type="button"></button>
            <br/><br/>
        </div>
    </div>
</section>
