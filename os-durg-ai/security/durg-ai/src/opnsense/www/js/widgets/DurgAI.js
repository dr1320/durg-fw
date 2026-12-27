/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * Dashboard widget: pending suggestions, audit findings, baseline progress, the
 * model and the top findings. All values go
 * through $('<div/>').text() - finding titles are attacker-influenced.
 */

export default class DurgAI extends BaseTableWidget {
    constructor() {
        super();
        this.tickTimeout = 120;
    }

    getMarkup() {
        const $container = $('<div></div>');
        $container.append(this.createTable('durgai-summary', {headerPosition: 'left'}));
        $container.append(this.createTable('durgai-top', {headerPosition: 'top', headers: [
            this.translations.severity, this.translations.finding, this.translations.status
        ]}));
        return $container;
    }

    static esc(v) {
        return $('<div/>').text(v === undefined || v === null ? '' : String(v)).html();
    }

    async onWidgetTick() {
        const data = await this.ajaxCall('/api/durgai/suggestions/summary');
        if (!data || data.status !== 'ok') {
            this.updateTable('durgai-summary', [[this.translations.state, DurgAI.esc(this.translations.unavailable)]]);
            return;
        }
        const st = await this.ajaxCall('/api/durgai/tools/status');
        const b = (st && st.baseline) ? st.baseline : {};
        const m = (st && typeof st.model === 'string') ? (st.model.match(/language model:\s*(.*)/) || [])[1] : '';
        this.updateTable('durgai-summary', [
            [this.translations.pending, '<a href="/ui/durgai/index/suggestions">' + DurgAI.esc(data.pending) + '</a>'],
            [this.translations.audit, DurgAI.esc(data.audit_open || 0)],
            [this.translations.baseline, DurgAI.esc((b.learned_days || 0) + ' / ' + (b.baseline_days || 30))],
            [this.translations.blocks, DurgAI.esc(data.active_blocks)],
            [this.translations.model, DurgAI.esc(m || '-')],
            [this.translations.lastrun, DurgAI.esc(data.last_triage ? new Date(data.last_triage * 1000).toLocaleString() : '-')],
            ['', '<a href="/ui/durgai/index/overview">' + DurgAI.esc(this.translations.overview) + '</a>']
        ]);
        const rows = (data.top || []).map(s => [
            DurgAI.esc(s.severity),
            '<a href="/ui/durgai/index/suggestions">' + DurgAI.esc(s.title) + '</a>',
            DurgAI.esc(s.status)
        ]);
        this.updateTable('durgai-top', rows);
    }
}
