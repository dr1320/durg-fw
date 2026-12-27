#!/usr/local/bin/php
<?php

/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * Create ONE firewall rule, DISABLED, from a draft that suggestions.py has
 * already re-validated (rules.py). Called only from suggestions.py approve.
 *
 *   rule_create.php <json file>
 *
 * Uses the MVC filter model (Firewall: Rules / Automation). The model runs
 * its own validation as well; any message aborts without saving. The rule
 * is never enabled here and the filter is not reloaded: an administrator
 * reviews and enables it in the GUI.
 */

require_once('script/load_phalcon.php');

use OPNsense\Core\Config;

function out($a)
{
    echo json_encode($a) . "\n";
    exit(0);
}

if ($argc != 2 || !is_file($argv[1])) {
    out(['status' => 'error', 'message' => 'usage']);
}
$draft = json_decode(file_get_contents($argv[1]), true);
$allowed = ['action', 'interface', 'direction', 'ipprotocol', 'protocol', 'source_net', 'source_port',
            'destination_net', 'destination_port', 'log', 'description'];
if (!is_array($draft) || array_diff(array_keys($draft), $allowed)) {
    out(['status' => 'error', 'message' => 'bad draft']);
}

$mdl = new \OPNsense\Firewall\Filter();
$seq = 0;
foreach ($mdl->rules->rule->iterateItems() as $rule) {
    $seq = max($seq, (int)(string)$rule->sequence);
}

$node = $mdl->rules->rule->Add();
$node->setNodes([
    'enabled' => '0',
    'sequence' => (string)min($seq + 10, 999999),
    'action' => $draft['action'],
    'quick' => '1',
    'interface' => $draft['interface'],
    'direction' => $draft['direction'],
    'ipprotocol' => $draft['ipprotocol'],
    'protocol' => $draft['protocol'],
    'source_net' => $draft['source_net'],
    'source_port' => $draft['source_port'],
    'destination_net' => $draft['destination_net'],
    'destination_port' => $draft['destination_port'],
    'log' => !empty($draft['log']) ? '1' : '0',
    'description' => 'DURG AI draft: ' . $draft['description'],
]);

$errors = [];
foreach ($mdl->performValidation() as $msg) {
    $errors[] = $msg->getField() . ': ' . $msg->getMessage();
}
if (!empty($errors)) {
    out(['status' => 'error', 'message' => 'model validation: ' . implode('; ', $errors)]);
}

$mdl->serializeToConfig();
Config::getInstance()->save();
out(['status' => 'ok', 'uuid' => $node->getAttributes()['uuid'] ?? '']);
