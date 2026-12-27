<?php

/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause, see DurgAI.php.
 */

function durgai_model()
{
    static $mdl = null;
    if ($mdl === null) {
        $mdl = new \OPNsense\DurgAI\DurgAI();
    }
    return $mdl;
}

function durgai_enabled()
{
    return (string)durgai_model()->general->enabled === '1';
}

function durgai_services()
{
    $services = [];
    if (!durgai_enabled()) {
        return $services;
    }
    $service = [
        'description' => gettext('DURG AI'),
        'configd' => [
            'restart' => ['durgai restart'],
            'start' => ['durgai start'],
            'stop' => ['durgai stop'],
        ],
        'name' => 'durgai',
    ];
    if ((string)durgai_model()->general->backend === 'local') {
        $service['pidfile'] = '/var/db/durg-ai/run/llama.pid';
    } else {
        $service['nocheck'] = true;
    }
    $services[] = $service;
    return $services;
}

function durgai_cron()
{
    $jobs = [];
    if (!durgai_enabled()) {
        return $jobs;
    }
    $mdl = durgai_model();
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl durgai triage', '*/' . (int)(string)$mdl->general->triage_interval];
    if ((string)$mdl->general->backend === 'remote') {
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl durgai fetch', '*/' . (int)(string)$mdl->remote->poll_interval];
    }
    if ((string)$mdl->anomaly->enabled === '1') {
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl durgai anomaly run', '*/' . (int)(string)$mdl->anomaly->interval];
        if ((string)$mdl->anomaly->scorer_source === 'self') {
            $jobs[]['autocron'] = ['/usr/local/sbin/configctl durgai baseline maintain', '23', '4'];
        }
    }
    if ((string)$mdl->audit->enabled === '1') {
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl durgai audit', '41', '3'];
    }
    /* expire approved blocks and re-assert the active ones in the pf table */
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl durgai blocks sync', '*/10'];
    return $jobs;
}

function durgai_syslog()
{
    return ['durgai' => ['facility' => ['durg-ai', 'durg-ai-llama']]];
}
