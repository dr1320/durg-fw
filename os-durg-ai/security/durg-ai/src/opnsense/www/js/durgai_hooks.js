/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * DURG AI buttons on pages outside the AI menu (0.4). Loaded by the page layout
 * only when this file exists (os-durg-ai installed). Adds:
 *   - Intrusion Detection, alert details: "Explain with AI" (read-only)
 *   - Firewall: Rules: "Draft rule with AI" (opens AI: Rule assistant)
 * Nothing is shown unless the user may use the AI pages (the API answers),
 * and every model answer is inserted with .text(), never as HTML.
 */

(function () {
    'use strict';
    if (typeof window.jQuery === 'undefined') {
        return;
    }
    const $ = window.jQuery;
    const path = window.location.pathname;
    let allowed = null;

    function whenAllowed(fn) {
        if (allowed !== null) {
            if (allowed) {
                fn();
            }
            return;
        }
        $.ajax({url: '/api/durgai/service/status', type: 'GET', dataType: 'json'})
            .done(function (d) {
                allowed = !!(d && d.status);
                if (allowed) {
                    fn();
                }
            })
            .fail(function () {
                allowed = false;
            });
    }

    function flatten(obj, prefix, out) {
        $.each(obj || {}, function (k, v) {
            const key = prefix ? prefix + '.' + k : k;
            if (v !== null && typeof v === 'object' && !Array.isArray(v)) {
                if (!prefix) {
                    flatten(v, key, out);
                }
            } else if (typeof v === 'string' || typeof v === 'number') {
                out[key] = String(v).substring(0, 150);
            }
        });
        return out;
    }

    /* ---------------------------------------------------- Intrusion Detection */
    if (path.indexOf('/ui/ids') === 0) {
        let lastAlert = null;
        $(document).on('click', '.command-alertinfo', function () {
            lastAlert = String($(this).data('row-id') || '');
        });
        const obs = new MutationObserver(function () {
            const tbl = $('table.ids-alert-info').not('[data-durgai]');
            if (!tbl.length || !lastAlert) {
                return;
            }
            tbl.attr('data-durgai', '1');
            const uuid = lastAlert;
            whenAllowed(function () {
                const box = $('<div class="durgai-explain" style="margin: 8px 0"/>');
                const btn = $('<button type="button" class="btn btn-default btn-sm"/>')
                    .append($('<i class="fa fa-microchip fa-fw"/>'), document.createTextNode(' Explain with AI'));
                const out = $('<div class="alert alert-info" style="display: none; margin-top: 8px; white-space: pre-wrap"/>');
                const note = $('<div class="text-muted" style="display: none; font-size: .9em"/>')
                    .text('AI explanation from the model on this unit. It is advice only; check the alert fields above.');
                btn.on('click', function () {
                    btn.prop('disabled', true);
                    out.show().text('The model is reading the alert (about 10-30 seconds)...');
                    $.ajax({url: '/api/ids/service/get_alert_info/' + uuid, type: 'GET', dataType: 'json'})
                        .done(function (data) {
                            const alert = flatten(data, '', {});
                            $.ajax({url: '/api/durgai/tools/explain', type: 'POST', dataType: 'json',
                                    data: {alert: JSON.stringify(alert)}})
                                .done(function (r) {
                                    out.text(r && r.status === 'ok' ? r.explanation : ((r && r.message) || 'No answer.'));
                                    note.toggle(!!(r && r.status === 'ok'));
                                })
                                .fail(function () {
                                    out.text('The AI did not answer (no permission or service off).');
                                })
                                .always(function () {
                                    btn.prop('disabled', false);
                                });
                        })
                        .fail(function () {
                            out.text('Could not read the alert.');
                            btn.prop('disabled', false);
                        });
                });
                box.append(btn, out, note);
                tbl.after(box);
            });
        });
        $(function () {
            obs.observe(document.body, {childList: true, subtree: true});
        });
    }

    /* ---------------------------------------------------- Firewall: Rules */
    if (path.indexOf('/ui/firewall/filter') === 0) {
        $(function () {
            whenAllowed(function () {
                const li = $('<li/>').append(
                    $('<a class="btn btn-default btn-sm" href="/ui/durgai/index/assistant"/>')
                        .attr('title', 'Describe a rule in plain language; the AI drafts it (created disabled)')
                        .append($('<i class="fa fa-magic fa-fw"/>'), document.createTextNode(' Draft rule with AI'))
                );
                $('header.page-content-head ul.list-inline').first().append(li);
            });
        });
    }
})();
