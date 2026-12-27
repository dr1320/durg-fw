#!/usr/local/bin/php
<?php

/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * Which local users still have a publicly known default password (the
 * upstream "opnsense", the DURG-FW kit default, or the lines of
 * /usr/local/etc/durgai/default-passwords). Prints user NAMES only - never a
 * password or a hash. Used by audit.py.
 */

require_once('script/load_phalcon.php');

use OPNsense\Core\Config;

$defaults = ['opnsense', 'drdo'];
$extra = '/usr/local/etc/durgai/default-passwords';
if (is_file($extra)) {
    foreach (file($extra, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
        $defaults[] = $line;
    }
}

$hits = [];
$cfg = Config::getInstance()->object();
if (isset($cfg->system->user)) {
    foreach ($cfg->system->user as $user) {
        $hash = (string)$user->password;
        if ($hash === '' || isset($user->disabled)) {
            continue;
        }
        foreach ($defaults as $pw) {
            if (password_verify($pw, $hash)) {
                $hits[] = (string)$user->name;
                break;
            }
        }
    }
}
echo json_encode(['status' => 'ok', 'users' => $hits]) . "\n";
