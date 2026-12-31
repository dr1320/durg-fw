#!/usr/local/bin/php
<?php

/*
 * DURG-FW kit 144: addresses that DURG-CMS blocks for a limited time (API: api/durgcms/block).
 *
 *   cmsblock.php add ADDRESS SECONDS BY    blocks an address, or changes the end of its block; ends its open connections
 *   cmsblock.php remove ADDRESS BY
 *   cmsblock.php list
 *   cmsblock.php tick                      every minute from cron and after a boot: ends expired blocks, fills the table
 *
 * The addresses are in the pf table durg_cms_deny. The automatic rule that uses it comes right after the DURG-CMS access
 * rule (filter.lib.inc), so a block never cuts DURG-CMS off. The configuration is not changed: a block needs no
 * filter reload, does not count as a configuration change and ends on the unit itself, with or without DURG-CMS.
 * State: /var/db/durg-cmsblock/blocks.json (root only).
 */

if (!defined('DURG_CB_TEST')) {
    define('DURG_CB_DIR', '/var/db/durg-cmsblock');
    define('DURG_CB_PFCTL', '/sbin/pfctl');
}

const CB_TABLE = 'durg_cms_deny';
const CB_MAX = 2000;
const CB_MAX_SECONDS = 2592000;         /* 30 days */

function cb_log($msg)
{
    openlog('durg-cmsblock', LOG_PID, LOG_AUTH);
    syslog(LOG_NOTICE, $msg);
}

function cb_clean($s)
{
    return substr(preg_replace('/[^\x20-\x7e]/', '', (string)$s), 0, 120);
}

function cb_pf($args, $in = null)
{
    $p = proc_open(array_merge([DURG_CB_PFCTL], $args), [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $io);
    if (!is_resource($p)) {
        return [1, 'pfctl does not start'];
    }
    fwrite($io[0], (string)$in);
    fclose($io[0]);
    $out = stream_get_contents($io[1]) . stream_get_contents($io[2]);
    return [proc_close($p), trim($out)];
}

function cb_load()
{
    $r = json_decode((string)@file_get_contents(DURG_CB_DIR . '/blocks.json'), true);
    return is_array($r) ? $r : [];
}

function cb_save($b)
{
    $f = DURG_CB_DIR . '/blocks.json';
    if (@file_put_contents($f . '.new', json_encode((object)$b)) === false) {
        return false;
    }
    chmod($f . '.new', 0600);
    return rename($f . '.new', $f);
}

/* the table holds exactly the active blocks */
function cb_sync($b)
{
    [$rc, $out] = cb_pf(['-t', CB_TABLE, '-T', 'replace', '-f', '-'], implode("\n", array_keys($b)) . "\n");
    return $rc === 0 ? null : 'pf table: ' . cb_clean($out);
}

function cb_refusal($ip)
{
    $n = @inet_pton($ip);
    if ($n === false) {
        return 'not an IP address';
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_RES_RANGE) === false || (strlen($n) === 4 && ord($n[0]) >= 224)
        || (strlen($n) === 16 && (ord($n[0]) === 0xff || (ord($n[0]) === 0xfe && (ord($n[1]) & 0xc0) === 0x80)))) {
        return 'reserved, loopback, link-local and multicast addresses are not blocked';
    }
    foreach (function_exists('net_get_interfaces') ? (net_get_interfaces() ?: []) : [] as $if) {
        foreach ($if['unicast'] ?? [] as $u) {
            if (isset($u['address']) && @inet_pton($u['address']) === $n) {
                return 'this is an address of this firewall';
            }
        }
    }
    /* DURG-CMS itself, also through host names and networks */
    [$rc] = cb_pf(['-t', 'durg_cms', '-T', 'test', $ip]);
    if ($rc === 0) {
        return 'this is an address of DURG-CMS';
    }
    return null;
}

function cb_view($b)
{
    $r = [];
    foreach ($b as $ip => $x) {
        $r[] = ['address' => (string)$ip, 'expires' => $x['expires'], 'since' => $x['since']];
    }
    return $r;
}

function cb_main($argv)
{
    if (!is_dir(DURG_CB_DIR) && !@mkdir(DURG_CB_DIR, 0700, true)) {
        return ['status' => 'failed', 'message' => 'cannot create ' . DURG_CB_DIR];
    }
    $lock = fopen(DURG_CB_DIR . '/lock', 'c');
    flock($lock, LOCK_EX);
    $cmd = $argv[1] ?? '';
    $all = cb_load();
    $b = array_filter($all, function ($x) {
        return $x['expires'] > time();
    });
    $raw = @inet_pton((string)($argv[2] ?? ''));
    $ip = $raw === false ? '' : inet_ntop($raw);
    if ($cmd === 'add') {
        $sec = (string)($argv[3] ?? '');
        if (!ctype_digit($sec) || (int)$sec < 60 || (int)$sec > CB_MAX_SECONDS) {
            return ['status' => 'failed', 'message' => 'seconds must be 60 to ' . CB_MAX_SECONDS];
        }
        if (($why = cb_refusal($ip)) !== null) {
            return ['status' => 'failed', 'message' => $why];
        }
        [, $rules] = cb_pf(['-sr']);
        if (strpos($rules, '<' . CB_TABLE) === false) {
            return ['status' => 'failed', 'message' => 'the block rule is not loaded: this firewall is not enrolled with a DURG-CMS address'];
        }
        if (!isset($b[$ip]) && count($b) >= CB_MAX) {
            return ['status' => 'failed', 'message' => 'too many blocked addresses (' . CB_MAX . ')'];
        }
        $b[$ip] = ['expires' => time() + (int)$sec, 'since' => $b[$ip]['since'] ?? time()];
        if (!cb_save($b)) {
            return ['status' => 'failed', 'message' => 'the block cannot be saved (disk full?)'];
        }
        if (($err = cb_sync($b)) !== null) {
            return ['status' => 'failed', 'message' => $err];
        }
        cb_pf(['-k', $ip]);             /* connections that are already open */
        cb_log("$ip blocked until " . gmdate('c', $b[$ip]['expires']) . ' by ' . cb_clean($argv[4] ?? '?'));
        return ['status' => 'ok', 'address' => $ip, 'expires' => $b[$ip]['expires']];
    }
    if ($cmd === 'remove') {
        if ($ip === '') {
            return ['status' => 'failed', 'message' => 'not an IP address'];
        }
        $had = isset($b[$ip]);
        unset($b[$ip]);
        if (!cb_save($b)) {
            return ['status' => 'failed', 'message' => 'the change cannot be saved (disk full?)'];
        }
        if (($err = cb_sync($b)) !== null) {
            return ['status' => 'failed', 'message' => $err];
        }
        if ($had) {
            cb_log("$ip released by " . cb_clean($argv[3] ?? '?'));
        }
        return ['status' => 'ok', 'address' => $ip, 'removed' => $had];
    }
    if ($cmd === 'list' || $cmd === 'tick') {
        if ($cmd === 'tick') {
            foreach (array_diff_key($all, $b) as $gone => $x) {
                cb_log("$gone released: its block has ended");
            }
            if (count($all) !== count($b) && !cb_save($b)) {
                return ['status' => 'failed', 'message' => 'the change cannot be saved (disk full?)'];
            }
            if (($err = cb_sync($b)) !== null) {
                return ['status' => 'failed', 'message' => $err];
            }
        }
        return ['status' => 'ok', 'blocks' => cb_view($b)];
    }
    return ['status' => 'failed', 'message' => 'unknown command'];
}

if (!defined('DURG_CB_TEST')) {
    $r = cb_main($argv);
    echo json_encode($r, JSON_UNESCAPED_SLASHES) . "\n";
    exit(0);                            /* configd drops the output of a script that ends with an error */
}
