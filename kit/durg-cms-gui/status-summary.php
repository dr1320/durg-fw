#!/usr/local/bin/php
<?php

/*
 * DURG-FW kit .50: status summary for DURG-CMS (one call per unit, read only).
 *
 *   configctl durgcms status summary        (API: GET api/durgcms/status/summary)
 *
 * Prints one JSON object: IDS/IPS state and the alerts of the last 24 hours, the antivirus state
 * and its detections, the signature ages, the file-integrity result, failed logins, the web GUI
 * certificate expiry, disk use and the firewall block counter. Counts and top-5 lists only: no
 * log lines, no configuration, no keys. The result is cached for CACHE_TTL seconds, so DURG-CMS
 * polling every few minutes costs one log scan per interval.
 *
 * Every source is optional: what is missing is reported as null / false, never as an error.
 */

const SCHEMA = 2;   // kit .53: 2 adds pf.state_limit, blocked_by_hour, top_blocked_ports/sources (additive)
const CACHE_FILE = '/var/run/durg-status-summary.json';
const CACHE_TTL = 240;
// the period: 24 hours (DURG-CMS dashboard, cached) or --days=N (1-31) for the unit's Security report
$DAYS = 1;
foreach ($argv ?? [] as $arg) {
    if (preg_match('/^--days=([0-9]{1,2})$/', $arg, $m) && (int)$m[1] >= 1 && (int)$m[1] <= 31) {
        $DAYS = (int)$m[1];
    }
}
// kit 142: a custom range --from=YYYY-MM-DD --to=YYYY-MM-DD (UTC days, both included, at most 31 days)
$FROM = $TO = null;
foreach ($argv ?? [] as $arg) {
    if (preg_match('/^--(from|to)=(\d{4}-\d{2}-\d{2})$/', $arg, $m) && ($t = strtotime($m[2] . 'T00:00:00Z')) !== false) {
        if ($m[1] === 'from') {
            $FROM = $t;
        } else {
            $TO = $t;
        }
    }
}
$CUSTOM = $FROM !== null && $TO !== null && $TO >= $FROM && $TO - $FROM <= 30 * 86400 && $FROM <= time();
if ($CUSTOM) {
    $DAYS = intdiv($TO - $FROM, 86400) + 1;
    $GLOBALS['durg_period'] = [$FROM, min(time(), $TO + 86399)];
} else {
    $GLOBALS['durg_period'] = [time() - $DAYS * 86400, time()];
}
define('WINDOW', $DAYS * 86400);
define('CUSTOM_RANGE', $CUSTOM);

/* kit 142: the period every counter uses (the previous-period run shifts it) */
function durg_from()
{
    return $GLOBALS['durg_period'][0];
}

function durg_to()
{
    return $GLOBALS['durg_period'][1];
}

function in_period($t)
{
    return $t !== null && $t !== false && $t >= durg_from() && $t <= durg_to();
}
// kit 141: --report = the unit's Security report: computed every time (never the DURG-CMS cache), with evidence
define('REPORT', in_array('--report', $argv ?? [], true));
const EVE_MAX_BYTES = 536870912;   // kit .53: at most 512 MB of eve.json in the period (binary search to its start)
const LOG_MAX_BYTES = 16777216;    // and of each syslog file
const TOP = 5;

function clean($s, $n = 160)
{
    $s = preg_replace('/[^\x20-\x7e]/', '', (string)$s);
    return strlen($s) > $n ? substr($s, 0, $n) : $s;
}

function ip_ok($s)
{
    return filter_var($s, FILTER_VALIDATE_IP) !== false ? $s : null;
}

function top($counts, $key, $n = TOP)
{
    arsort($counts);
    $r = [];
    foreach (array_slice($counts, 0, $n, true) as $k => $c) {
        $r[] = [$key => (string)$k, 'count' => $c];
    }
    return $r;
}

function running($name)
{
    exec('/bin/pgrep -x ' . escapeshellarg($name) . ' 2>/dev/null', $o, $rc);
    return $rc === 0;
}

function days_since($ts)
{
    return $ts ? max(0, (int)floor((time() - $ts) / 86400)) : null;
}

/* lines of a file from at most $max bytes before its end (the first, partial line is dropped) */
/* the last $max bytes of a file, line by line (a generator: the file is never held in memory) */
function tail_lines($file, $max)
{
    $fh = @fopen($file, 'r');
    if (!$fh) {
        return;
    }
    $size = @filesize($file);
    if ($size > $max) {
        fseek($fh, $size - $max);
        fgets($fh);
    }
    while (($l = fgets($fh)) !== false) {
        yield $l;
    }
    fclose($fh);
}

/* kit .53: the eve.json lines from $since on. eve.json is in time order, so the start of the period is
 * found by a binary search on the "timestamp" of the line at a byte offset; then only the period is
 * read, line by line. (Before: the last 32 MB only - with the AI anomaly detection logging flow, dns and
 * tls events, alerts of the last hours fell outside that window and were not counted.) */
function eve_lines_since($file, $since, $max = EVE_MAX_BYTES)
{
    $fh = @fopen($file, 'r');
    if (!$fh) {
        return;
    }
    $size = (int)@filesize($file);
    $lo = 0;
    $hi = $size;
    while ($hi - $lo > 65536) {
        $mid = intdiv($lo + $hi, 2);
        fseek($fh, $mid);
        fgets($fh);
        $t = null;
        for ($i = 0; $i < 20 && ($l = fgets($fh)) !== false; $i++) {
            if (preg_match('/"timestamp":"([^"]+)"/', $l, $m) && ($t = strtotime($m[1])) !== false) {
                break;
            }
            $t = null;
        }
        if ($t !== null && $t < $since) {
            $lo = $mid;
        } else {
            $hi = $mid;
        }
    }
    // never more than $max bytes (a flood): then the newest part
    $lo = max($lo, $size - $max);
    fseek($fh, $lo);
    if ($lo > 0) {
        fgets($fh);
    }
    while (($l = fgets($fh)) !== false) {
        yield $l;
    }
    fclose($fh);
}

/* the dated syslog files of a log directory that can hold the last 24 hours (today, yesterday) */
function syslog_files($dir, $prefix)
{
    $f = [];
    for ($t = durg_from(); $t < durg_to() + 86400; $t += 86400) {
        $p = sprintf('%s/%s_%s.log', $dir, $prefix, date('Ymd', $t));
        if (is_file($p)) {
            $f[$p] = true;
        }
    }
    return array_keys($f);
}

/* RFC 5424 line from syslog-ng: "<pri>1 2026-11-29T00:37:34+05:30 host prog pid - [meta ...] msg" */
function syslog_ts($line)
{
    if (preg_match('/^<\d+>\d+ (\S+) /', $line, $m)) {
        $t = strtotime($m[1]);
        return $t === false ? null : $t;
    }
    return null;
}

function cfg()
{
    static $x = null;
    if ($x === null) {
        $x = @simplexml_load_file('/conf/config.xml') ?: false;
    }
    return $x;
}

function cfg_val($xpath)
{
    $x = cfg();
    if (!$x) {
        return null;
    }
    $r = $x->xpath($xpath);
    return ($r && isset($r[0])) ? trim((string)$r[0]) : null;
}

function ids_summary()
{
    $enabled = cfg_val('//IDS/general/enabled') === '1';
    $mode = cfg_val('//IDS/general/mode');
    $r = [
        'enabled' => $enabled,
        'mode' => $mode === null ? null : (in_array($mode, ['netmap', 'divert'], true) ? 'ips' : 'ids'),
        'running' => running('suricata'),
        'rules_date' => null,
        'rules_age_days' => null,
        'rules_version' => null,
        'alerts_24h' => ['total' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'blocked' => 0],
        'alerts_by_hour' => array_fill(0, 24, 0),      // [0] = 24 to 23 hours ago ... [23] = the last hour
        'top_signatures' => [],
        'top_sources' => [],
    ];
    // kit .51: Layer 7 application detection (its own block; not counted as threats)
    $apps = ['total' => 0, 'blocked' => 0, 'top' => [], 'by_category' => []];
    $appCnt = $appCat = $appBlk = [];
    $info = @parse_ini_file('/usr/local/share/durg/sigbundle.info', false, INI_SCANNER_RAW) ?: [];
    if (!empty($info['created']) && ($t = strtotime($info['created'])) !== false) {
        $r['rules_date'] = gmdate('Y-m-d', $t);
        $r['rules_age_days'] = days_since($t);
    }
    if (!empty($info['suricata_version'])) {
        $r['rules_version'] = clean($info['suricata_version'], 20);
    }
    $since = durg_from();
    $sig = $sigName = $sigSev = $src = [];
    // the current eve log and the rotated ones (uncompressed) that can hold events of the period
    $eves = array_filter(glob('/var/log/suricata/eve.json*') ?: [], fn ($f) => !preg_match('/\.(gz|bz2|xz)$/', $f));
    rsort($eves);
    foreach ($eves as $f) {
        if (!is_file($f) || filemtime($f) < $since) {
            continue;
        }
        foreach (eve_lines_since($f, $since) as $l) {
            if (strpos($l, '"event_type":"alert"') === false) {
                continue;
            }
            $e = json_decode($l, true);
            if (!is_array($e) || empty($e['alert']) || empty($e['timestamp'])) {
                continue;
            }
            $t = strtotime($e['timestamp']);
            if ($t === false || !in_period($t)) {
                continue;
            }
            $a = $e['alert'];
            // application detection rules: OPNsense "OPN_<Category> - <App> - ..." and DURG "DURG-FW APP <category>: <App> (..."
            $sigtxt = (string)($a['signature'] ?? '');
            if (preg_match('/^OPN_([A-Za-z_]+) - (.+?) - /', $sigtxt, $am) || preg_match('/^DURG-FW APP ([a-z_-]+): (.+?) \(/', $sigtxt, $am)) {
                $app = clean($am[2], 60);
                $cat = strtolower(str_replace('_', '-', clean($am[1], 30)));
                $apps['total']++;
                $appCnt[$app] = ($appCnt[$app] ?? 0) + 1;
                $appCat[$app] = $cat;
                $apps['by_category'][$cat] = ($apps['by_category'][$cat] ?? 0) + 1;
                if (($a['action'] ?? '') === 'blocked') {
                    $apps['blocked']++;
                    $appBlk[$app] = ($appBlk[$app] ?? 0) + 1;
                }
                continue;
            }
            $r['alerts_24h']['total']++;
            $r['alerts_by_hour'][min(23, max(0, 23 - intdiv(durg_to() - $t, 3600)))]++;
            $sev = (int)($a['severity'] ?? 3);
            $r['alerts_24h'][$sev <= 1 ? 'high' : ($sev == 2 ? 'medium' : 'low')]++;
            if (($a['action'] ?? '') === 'blocked') {
                $r['alerts_24h']['blocked']++;
            }
            $id = (string)(int)($a['signature_id'] ?? 0);
            $sig[$id] = ($sig[$id] ?? 0) + 1;
            $sigName[$id] = clean($a['signature'] ?? '');
            $sigSev[$id] = min($sigSev[$id] ?? 3, $sev);
            if (($ip = ip_ok($e['src_ip'] ?? '')) !== null) {
                $src[$ip] = ($src[$ip] ?? 0) + 1;
            }
        }
    }
    foreach (top($sig, 'sid') as $s) {
        $s['signature'] = $sigName[$s['sid']];
        $s['severity'] = $sigSev[$s['sid']];
        $r['top_signatures'][] = $s;
    }
    $r['top_sources'] = top($src, 'ip');
    arsort($appCnt);
    foreach (array_slice($appCnt, 0, 10, true) as $app => $c) {
        $apps['top'][] = ['app' => (string)$app, 'category' => $appCat[$app], 'count' => $c, 'blocked' => $appBlk[$app] ?? 0];
    }
    arsort($apps['by_category']);
    $r['apps'] = $apps;
    return $r;
}

/* kit .51: AI assistant (os-durg-ai) - state and pending findings */
function ai_summary()
{
    $r = ['installed' => is_file('/usr/local/opnsense/scripts/durgai/suggestions.py'), 'enabled' => false, 'llm' => false,
        'pending' => 0, 'active_blocks' => 0, 'top' => []];
    if (!$r['installed']) {
        return $r;
    }
    $r['enabled'] = cfg_val('//durgai/general/enabled') === '1';
    $r['llm'] = $r['enabled'] && cfg_val('//durgai/general/backend') === 'local';
    if (!$r['enabled']) {
        return $r;
    }
    $j = @json_decode((string)shell_exec('/usr/local/bin/python3 /usr/local/opnsense/scripts/durgai/suggestions.py summary 2>/dev/null'), true);
    if (is_array($j)) {
        $r['pending'] = max(0, (int)($j['pending'] ?? 0));
        $r['active_blocks'] = max(0, (int)($j['active_blocks'] ?? 0));
        foreach (array_slice(is_array($j['top'] ?? null) ? $j['top'] : [], 0, 5) as $t) {
            if (is_array($t)) {
                $r['top'][] = ['severity' => clean($t['severity'] ?? '', 12), 'title' => clean($t['title'] ?? '', 160)];
            }
        }
    }
    return $r;
}

/* kit .51: which components run (durg-features) */
function components_summary()
{
    $r = [];
    if (is_file('/usr/local/opnsense/scripts/durg/features.php')) {
        exec('/usr/local/bin/php /usr/local/opnsense/scripts/durg/features.php get 2>/dev/null', $o);
        foreach ($o as $l) {
            if (preg_match('/^(ids|apps|av|ai)=([a-z0-9]+)$/', $l, $m)) {
                $r[$m[1]] = $m[2];
            }
        }
    }
    return $r;
}

function cvd_date($file)
{
    $h = @file_get_contents($file, false, null, 0, 512);
    // "ClamAV-VDB:25 Nov 2026 06-26 +0000:28194:355842:90:..."
    if ($h && preg_match('/^ClamAV-VDB:(\d{1,2} \w{3} \d{4}) (\d{2})-(\d{2}) ([+-]\d{4}):(\d+):/', $h, $m)) {
        $t = strtotime("{$m[1]} {$m[2]}:{$m[3]} {$m[4]}");
        return [$t === false ? null : $t, (int)$m[5]];
    }
    return [null, null];
}

function av_summary()
{
    $r = [
        'clamav_enabled' => cfg_val('//clamav/general/enabled') === '1',
        'clamav_running' => running('clamd'),
        'cicap_enabled' => cfg_val('//cicap/antivirus/enable_clamav') === '1',
        'cicap_running' => running('c-icap'),
        'db_date' => null,
        'db_age_days' => null,
        'daily_version' => null,
        'detections_24h' => 0,
        'top_detections' => [],
    ];
    foreach (['/var/db/clamav/daily.cld', '/var/db/clamav/daily.cvd'] as $f) {
        if (is_file($f)) {
            [$t, $v] = cvd_date($f);
            if ($t) {
                $r['db_date'] = gmdate('Y-m-d', $t);
                $r['db_age_days'] = days_since($t);
                $r['daily_version'] = $v;
                break;
            }
        }
    }
    $since = durg_from();
    $names = [];
    // clamd logs through syslog-ng to /var/log/clamd/clamd_YYYYMMDD.log (os-clamav local filter [clamd]);
    // c-icap scans through clamd, so proxy detections ("stream(...): X FOUND") are there as well
    foreach (array_merge(syslog_files('/var/log/clamd', 'clamd'), syslog_files('/var/log/clamav', 'clamav')) as $f) {
        foreach (tail_lines($f, LOG_MAX_BYTES) as $l) {
            // clamd: "stream(10.0.0.5@51234): Eicar-Test-Signature FOUND"
            if (!preg_match('/: (\S+) FOUND\s*$/', $l, $m)) {
                continue;
            }
            $t = syslog_ts($l);
            if ($t !== null && !in_period($t)) {
                continue;
            }
            $r['detections_24h']++;
            $n = clean($m[1], 100);
            $names[$n] = ($names[$n] ?? 0) + 1;
        }
    }
    $r['top_detections'] = top($names, 'name');
    return $r;
}

function integrity_summary()
{
    $d = '/conf/durg-integrity';
    $r = ['baseline' => is_file("$d/created"), 'baseline_date' => null, 'last_check' => null,
        'result' => 'never', 'changed_count' => 0, 'changed' => []];
    if ($r['baseline']) {
        $t = (int)trim((string)@file_get_contents("$d/created"));
        $r['baseline_date'] = $t > 0 ? gmdate('c', $t) : null;
    }
    if (!is_file("$d/last-check")) {
        return $r;
    }
    $r['last_check'] = gmdate('c', filemtime("$d/last-check"));
    // mtree output per tree: "== /usr/local/etc/rc.d ==", then "sshd changed" / "extra: x" / "missing: x"
    // (or "MISSING TREE /x", "NO BASELINE FOR /x"), each followed by indented detail lines
    $lines = [];
    $tree = '';
    foreach (file("$d/last-check", FILE_IGNORE_NEW_LINES) ?: [] as $l) {
        if (preg_match('/^== (.+) ==$/', $l, $m)) {
            $tree = rtrim($m[1], '/');
            continue;
        }
        if (trim($l) === '' || $l[0] === ' ' || $l[0] === "\t") {
            continue;
        }
        if (preg_match('/^(extra|missing): (?:\.\/)?(.+)$/', $l, $m)) {
            $l = "{$m[1]}: {$tree}/{$m[2]}";
        } elseif (preg_match('/^(?:\.\/)?(\S.*?)(?: changed|:)\s*$/', $l, $m) && $tree !== '') {
            // FreeBSD mtree: "path: " followed by indented "size/sha256digest (expected, found)" lines
            $l = "changed: {$tree}/{$m[1]}";
        }
        $lines[] = clean($l, 200);
    }
    $r['changed_count'] = count($lines);
    $r['changed'] = array_slice($lines, 0, 20);
    $r['result'] = count($lines) ? 'changed' : 'clean';
    // integrity.sh logs why: differences fully explained by package changes are a warning only
    if (count($lines)) {
        foreach (array_reverse(syslog_files('/var/log/audit', 'audit')) as $f) {
            foreach (array_reverse(iterator_to_array(tail_lines($f, LOG_MAX_BYTES), false)) as $l) {
                if (strpos($l, ' durg-integrity ') === false) {
                    continue;
                }
                if (strpos($l, 'all explained by package changes') !== false) {
                    $r['result'] = 'package_changes';
                }
                break 2;
            }
        }
    }
    return $r;
}

function logins_summary()
{
    $since = durg_from();
    $r = ['failed_24h' => 0, 'gui' => 0, 'ssh' => 0, 'console' => 0, 'top_sources' => []];
    $src = [];
    foreach (syslog_files('/var/log/audit', 'audit') as $f) {
        foreach (tail_lines($f, LOG_MAX_BYTES) as $l) {
            $kind = $ip = null;
            if (preg_match("/Web GUI authentication error for '.*' from (\S+)/", $l, $m)) {
                $kind = 'gui';
                $ip = $m[1];
            } elseif (preg_match('/sshd\S* .*(?:Failed (?:password|keyboard-interactive\S*|publickey) for|Invalid user) .* from (\S+)/', $l, $m)) {
                $kind = 'ssh';
                $ip = $m[1];
            } elseif (preg_match('/could not authenticate for login\./', $l)) {
                $kind = 'console';
            }
            if ($kind === null) {
                continue;
            }
            $t = syslog_ts($l);
            if ($t !== null && !in_period($t)) {
                continue;
            }
            $r[$kind]++;
            $r['failed_24h']++;
            if ($ip !== null && ($ip = ip_ok($ip)) !== null) {
                $src[$ip] = ($src[$ip] ?? 0) + 1;
            }
        }
    }
    $r['top_sources'] = top($src, 'ip');
    return $r;
}

function cert_summary()
{
    $r = ['gui_expires' => null, 'gui_days_left' => null];
    $ref = cfg_val('/*/system/webgui/ssl-certref');
    if ($ref === null || !preg_match('/^[0-9a-f]+$/', $ref)) {
        return $r;
    }
    $crt = cfg_val('/*/cert[refid="' . $ref . '"]/crt');
    $x = $crt ? @openssl_x509_parse(base64_decode($crt)) : false;
    if ($x && !empty($x['validTo_time_t'])) {
        $r['gui_expires'] = gmdate('c', $x['validTo_time_t']);
        $r['gui_days_left'] = (int)floor(($x['validTo_time_t'] - time()) / 86400);
    }
    return $r;
}

function disk_summary()
{
    $r = [];
    exec('/bin/df -k -t ufs,zfs 2>/dev/null', $o);
    foreach (array_slice($o, 1) as $l) {
        $p = preg_split('/\s+/', trim($l));
        if (count($p) >= 6 && in_array($p[5], ['/', '/var', '/var/log', '/tmp'], true)) {
            $r[] = ['mount' => $p[5], 'used_pct' => (int)rtrim($p[4], '%'), 'size_mb' => (int)round($p[1] / 1024)];
        }
    }
    return $r;
}

function pf_summary()
{
    $r = ['states' => null, 'state_limit' => null, 'blocked_packets' => 0,
        // kit .53 (schema 2, dashboard): blocked packets logged per hour and the most blocked ports and sources
        'blocked_logged_24h' => 0, 'blocked_by_hour' => array_fill(0, 24, 0), 'top_blocked_ports' => [],
        'top_blocked_sources' => []];
    exec('/sbin/pfctl -si 2>/dev/null', $o);
    foreach ($o as $l) {
        if (preg_match('/^\s*current entries\s+(\d+)/', $l, $m)) {
            $r['states'] = (int)$m[1];
        }
    }
    $o = [];
    exec('/sbin/pfctl -sm 2>/dev/null', $o);
    foreach ($o as $l) {
        if (preg_match('/^states\s+hard limit\s+(\d+)/', $l, $m)) {
            $r['state_limit'] = (int)$m[1];
        }
    }
    // the firewall log: filterlog CSV, "...,<iface>,<reason>,<action>,<dir>,<4|6>,..." (logged rules only)
    $since = durg_from();
    $ports = $srcs = [];
    foreach (syslog_files('/var/log/filter', 'filter') as $f) {
        foreach (tail_lines($f, LOG_MAX_BYTES) as $l) {
            if (strpos($l, ',block,') === false || ($p = strpos($l, '] ')) === false) {
                continue;
            }
            $t = syslog_ts($l);
            if (!in_period($t)) {
                continue;
            }
            $c = explode(',', trim(substr($l, $p + 2)));
            if (count($c) < 20 || ($c[6] ?? '') !== 'block' || ($c[7] ?? '') !== 'in') {
                continue;
            }
            $r['blocked_logged_24h']++;
            $r['blocked_by_hour'][min(23, max(0, 23 - intdiv(durg_to() - $t, 3600)))]++;
            if ($c[8] === '4') {
                [$proto, $src, $dport] = [$c[16] ?? '', $c[18] ?? '', $c[21] ?? ''];
            } else {
                [$proto, $src, $dport] = [$c[12] ?? '', $c[15] ?? '', $c[18] ?? ''];
            }
            if (($ip = ip_ok($src)) !== null) {
                $srcs[$ip] = ($srcs[$ip] ?? 0) + 1;
            }
            if (in_array($proto, ['tcp', 'udp'], true) && ctype_digit($dport)) {
                $k = $dport . '/' . strtoupper($proto);
                $ports[$k] = ($ports[$k] ?? 0) + 1;
            }
        }
    }
    $r['top_blocked_ports'] = top($ports, 'port');
    $r['top_blocked_sources'] = top($srcs, 'ip');
    // packets matched by block rules since the rules were last loaded
    $o = [];
    exec('/sbin/pfctl -vsr 2>/dev/null', $o);
    $block = false;
    foreach ($o as $l) {
        if ($l !== '' && $l[0] !== ' ' && $l[0] !== "\t") {
            $block = strpos($l, 'block ') === 0;
        } elseif ($block && preg_match('/Packets:\s+(\d+)/', $l, $m)) {
            $r['blocked_packets'] += (int)$m[1];
        }
    }
    return $r;
}

/* kit 141: blocked packets per day of the period (the hourly histogram covers the last 24 hours only) */
function blocked_by_day()
{
    $since = durg_from();
    $days = array_fill(0, intdiv(WINDOW, 86400), 0);
    foreach (syslog_files('/var/log/filter', 'filter') as $f) {
        foreach (tail_lines($f, LOG_MAX_BYTES) as $l) {
            if (strpos($l, ',block,in,') === false) {
                continue;
            }
            $t = syslog_ts($l);
            if (!in_period($t)) {
                continue;
            }
            $i = count($days) - 1 - intdiv(durg_to() - $t, 86400);
            if ($i >= 0) {
                $days[$i]++;
            }
        }
    }
    $r = [];
    foreach ($days as $i => $n) {
        $r[] = ['day' => gmdate('Y-m-d', durg_to() - (count($days) - 1 - $i) * 86400), 'count' => $n];
    }
    return $r;
}

/* kit 142: VPN - WireGuard peers (handshake within 3 minutes = connected), IPsec security associations, OpenVPN
 * instances, and failed IPsec authentications in the period (ipsec log) */
function wg_peer_name($pubkey)
{
    static $names = null;
    if ($names === null) {
        $names = [];
        $x = cfg();
        foreach (($x ? $x->xpath('//OPNsense/wireguard/client/clients/client') : []) ?: [] as $p) {
            $names[(string)$p->pubkey] = clean($p->name, 64);
        }
    }
    return $names[$pubkey] ?? '';
}

/* kit 144: what DURG-CMS may use on this unit besides the summary itself */
function features_summary()
{
    $r = ['vpn_peer_key'];
    foreach (['safeapply' => 'safeapply.php', 'block' => 'cmsblock.php'] as $k => $f) {
        if (is_file(__DIR__ . '/' . $f)) {
            $r[] = $k;
        }
    }
    return $r;
}

function vpn_summary()
{
    $r = ['wireguard_peers' => 0, 'wireguard_connected' => 0, 'wireguard_rx' => 0, 'wireguard_tx' => 0,
        'ipsec_established' => 0, 'ipsec_connecting' => 0, 'openvpn_instances' => 0, 'ipsec_auth_failures' => 0, 'peers' => []];
    exec('/usr/bin/wg show all dump 2>/dev/null', $o);
    foreach ($o as $l) {
        $c = explode("\t", $l);
        if (count($c) < 9) {
            continue;                       // the interface line has 5 fields, a peer line 9
        }
        $r['wireguard_peers']++;
        $hs = (int)$c[5];
        $up = $hs > 0 && time() - $hs < 180;
        $r['wireguard_connected'] += $up ? 1 : 0;
        $r['wireguard_rx'] += (int)$c[6];
        $r['wireguard_tx'] += (int)$c[7];
        // kit 144: the public key identifies a peer whose address changes; the name is the one from the configuration
        if (count($r['peers']) < 50) {
            $r['peers'][] = ['tunnel' => clean($c[0], 20), 'key' => clean($c[1], 44), 'name' => wg_peer_name($c[1]), 'endpoint' => clean($c[3] === '(none)' ? '-' : $c[3], 60),
                'state' => $up ? 'connected' : ($hs > 0 ? 'idle' : 'never'), 'last_handshake' => $hs > 0 ? gmdate('c', $hs) : null];
        }
    }
    $o = [];
    exec('/usr/local/sbin/swanctl --list-sas 2>/dev/null', $o);
    foreach ($o as $l) {
        if (preg_match('/^\S.*: #\d+, (\w+), IKEv/', $l, $m)) {
            $r[$m[1] === 'ESTABLISHED' ? 'ipsec_established' : 'ipsec_connecting']++;
        }
    }
    $x = cfg();
    foreach (['//openvpn/openvpn-server', '//openvpn/openvpn-client', '//OpenVPN/Instances/Instance'] as $q) {
        foreach (($x ? $x->xpath($q) : []) ?: [] as $i) {
            if ((string)($i->disable ?? '') !== '1' && (string)($i->enabled ?? '1') !== '0') {
                $r['openvpn_instances']++;
            }
        }
    }
    foreach (syslog_files('/var/log/ipsec', 'ipsec') as $f) {
        foreach (tail_lines($f, LOG_MAX_BYTES) as $l) {
            if (preg_match('/AUTHENTICATION_FAILED|authentication of .* failed|NO_PROPOSAL_CHOSEN/', $l) && in_period(syslog_ts($l))) {
                $r['ipsec_auth_failures']++;
            }
        }
    }
    return $r;
}

/* kit 142: web proxy and URL filter - requests and refusals in the period (squid access.log, native format:
 * "<epoch>.<ms> <elapsed> <client> <code>/<status> <bytes> <method> <url> ...") */
function proxy_summary()
{
    $r = ['enabled' => cfg_val('//OPNsense/proxy/general/enabled') === '1', 'requests' => 0, 'denied' => 0,
        'top_denied' => [], 'top_domains' => []];
    $f = '/var/log/squid/access.log';
    if (!is_file($f)) {
        return $r;
    }
    $den = $dom = [];
    foreach (tail_lines($f, LOG_MAX_BYTES) as $l) {
        $c = preg_split('/\s+/', trim($l));
        if (count($c) < 7 || !ctype_digit(strtok($c[0], '.')) || !in_period((int)$c[0])) {
            continue;
        }
        $host = parse_url(strpos($c[6], '://') === false ? 'http://' . $c[6] : $c[6], PHP_URL_HOST);
        $host = clean(strtolower((string)$host), 80);
        $r['requests']++;
        if ($host !== '') {
            $dom[$host] = ($dom[$host] ?? 0) + 1;
        }
        if (strpos($c[3], 'TCP_DENIED') === 0 || strpos($c[3], '/403') !== false) {
            $r['denied']++;
            if ($host !== '') {
                $den[$host] = ($den[$host] ?? 0) + 1;
            }
        }
    }
    $r['top_denied'] = top($den, 'domain');
    $r['top_domains'] = top($dom, 'domain');
    return $r;
}

/* kit 142: DNS blocklist - entries loaded and, when the resolver keeps query statistics, the blocked queries
 * (stats.py totals: the statistics period of the resolver, not the report period) */
function dns_summary()
{
    $r = ['blocklist_entries' => null, 'statistics' => false, 'queries' => null, 'blocked' => null, 'top_blocked' => [],
        'statistics_since' => null];
    $sz = @file_get_contents('/var/unbound/data/dnsbl.size');
    if ($sz !== false && trim($sz) !== '') {
        $r['blocklist_entries'] = (int)trim($sz);
    }
    if (!is_file('/var/unbound/data/unbound.duckdb')) {
        return $r;
    }
    $j = @json_decode((string)shell_exec('/usr/local/bin/python3 /usr/local/opnsense/scripts/unbound/stats.py totals --max 5 2>/dev/null'), true);
    if (is_array($j)) {
        $r['statistics'] = true;
        $r['queries'] = (int)($j['total'] ?? 0);
        $r['blocked'] = (int)($j['blocked']['total'] ?? ($j['blocked'] ?? 0));
        foreach (array_slice(is_array($j['top_blocked'] ?? null) ? $j['top_blocked'] : [], 0, 5, true) as $d => $v) {
            $r['top_blocked'][] = ['domain' => clean($d, 80), 'count' => (int)(is_array($v) ? ($v['total'] ?? 0) : $v)];
        }
        $r['statistics_since'] = !empty($j['start_time']) ? gmdate('c', (int)$j['start_time']) : null;
    }
    return $r;
}

/* kit 142: the key figures of the same-length period before this one (report comparison) */
function previous_period()
{
    $keep = $GLOBALS['durg_period'];
    $len = $keep[1] - $keep[0];
    $GLOBALS['durg_period'] = [$keep[0] - $len - 1, $keep[0] - 1];
    $ids = ids_summary();
    $pf = pf_summary();
    $av = av_summary();
    $lg = logins_summary();
    $px = proxy_summary();
    $ev = evidence_summary();
    $vp = vpn_summary();
    $r = ['from' => gmdate('c', durg_from()), 'to' => gmdate('c', durg_to()),
        'ids_alerts' => $ids['alerts_24h']['total'], 'ids_blocked' => $ids['alerts_24h']['blocked'],
        'app_detections' => $ids['apps']['total'] ?? null, 'fw_blocked' => $pf['blocked_logged_24h'],
        'av_detections' => $av['detections_24h'], 'failed_logins' => $lg['failed_24h'],
        'proxy_denied' => $px['denied'], 'ipsec_auth_failures' => $vp['ipsec_auth_failures'],
        'config_changes' => $ev['config_changes_count']];
    $GLOBALS['durg_period'] = $keep;
    return $r;
}

/* kit 141: configuration-change texts name the changed page or API path; paths of plugins carry package names
 * (e.g. /api/netsnmp/...) - the report shows the functional name instead (as the menus do) */
function functional_path($s)
{
    static $map = ['quagga' => 'routing', 'frr' => 'routing', 'unbound' => 'dns-resolver', 'dnsmasq' => 'dns-dhcp',
        'netsnmp' => 'snmp', 'clamav' => 'antivirus', 'cicap' => 'icap', 'chrony' => 'time-sync', 'ntpd' => 'time-sync',
        'freeradius' => 'radius', 'haproxy' => 'load-balancer', 'crowdsec' => 'threat-intel', 'wazuhagent' => 'monitoring-agent',
        'wazuh' => 'monitoring-agent', 'kea' => 'dhcp', 'squid' => 'proxy', 'suricata' => 'ids', 'nut' => 'ups',
        'lighttpd' => 'web-server', 'syslogng' => 'syslog', 'strongswan' => 'ipsec', 'swanctl' => 'ipsec'];
    return preg_replace_callback('#(?<=/|^|\s|_)(' . implode('|', array_keys($map)) . ')(?=[/_.\s]|$)#i',
        function ($m) use ($map) { return $map[strtolower($m[1])]; }, $s);
}

/* kit 141: records of the security functions for the Security report (self-test, entropy health tests, revocation
 * check of the TLS log destinations, firmware updates, configuration changes) - read only, every source optional */
function evidence_summary()
{
    $since = durg_from();
    $r = ['selftest' => null, 'selftest_time' => null, 'rng_health_tests' => null, 'rng_failures' => 0,
        'tls_destinations' => [], 'firmware_updates' => [], 'config_changes_count' => 0, 'config_changes' => []];
    $f = '/var/log/durg-selftest.log';
    if (is_file($f)) {
        foreach (array_reverse(file($f, FILE_IGNORE_NEW_LINES) ?: []) as $l) {
            if (strpos($l, 'cryptographic self-test:') !== false) {
                $r['selftest'] = clean(trim($l), 120);
                break;
            }
        }
        $r['selftest_time'] = gmdate('c', filemtime($f));
    }
    $r['rng_health_tests'] = trim((string)shell_exec('/sbin/sysctl -n kern.random.nist_healthtest_enabled 2>/dev/null')) === '1';
    foreach (syslog_files('/var/log/system', 'system') as $f) {
        foreach (tail_lines($f, LOG_MAX_BYTES) as $l) {
            if (strpos($l, 'random: health test') !== false && strpos($l, 'health test passed') === false) {
                $t = syslog_ts($l);
                if ($t === null || in_period($t)) {
                    $r['rng_failures']++;
                }
            }
        }
    }
    $x = cfg();
    foreach (($x ? $x->xpath('//Syslog/destinations/destination') : []) ?: [] as $d) {
        if (!in_array((string)$d->transport, ['tls4', 'tls6'], true) || (string)$d->enabled !== '1') {
            continue;
        }
        $id = str_replace('-', '', (string)$d['uuid']);
        $st = preg_match('/^[0-9a-f]+$/', $id) ? @file_get_contents("/usr/local/etc/syslog-ng/ca.d/{$id}.status") : false;
        $r['tls_destinations'][] = ['destination' => clean((string)$d->hostname, 80) . ':' . clean((string)$d->port, 6),
            'revocation_check' => (string)$d->require_crl !== '0',
            'state' => $st === false ? 'unknown' : clean(trim($st), 120)];
    }
    foreach (glob('/var/db/durg-fwupdate/*', GLOB_ONLYDIR) ?: [] as $d) {
        if (!is_file("$d/rc") || !in_period(filemtime("$d/rc"))) {
            continue;
        }
        $rc = trim((string)@file_get_contents("$d/rc"));
        // installed: the "update A -> B" line; refused or failed: the reason (last line)
        $res = @file("$d/result.txt", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
        $last = '';
        foreach ($rc === '0' ? $res : array_reverse($res) as $l) {
            if ($rc !== '0' ? trim($l) !== '' : strpos($l, 'fwupdate: update ') !== false) {
                $last = preg_replace('/^fwupdate: /', '', trim($l));
                break;
            }
        }
        $r['firmware_updates'][] = ['time' => gmdate('c', filemtime("$d/rc")),
            'release' => clean(trim((string)@file_get_contents("$d/target")), 40) ?: '-',
            'result' => $rc === '0' ? 'installed' : 'refused or failed', 'message' => clean($last, 160)];
    }
    usort($r['firmware_updates'], function ($a, $b) { return strcmp($b['time'], $a['time']); });
    // every saved configuration (/conf/backup/config-<time>.xml) carries the revision that made it: user and change
    $seen = [];
    $files = glob('/conf/backup/config-*.xml') ?: [];
    rsort($files, SORT_NATURAL);
    foreach (array_slice($files, 0, 500) as $f) {
        if (!preg_match('/config-(\d+)/', basename($f), $m) || !in_period((int)$m[1])) {
            continue;
        }
        $c = (string)@file_get_contents($f);
        if (!preg_match('#<revision>\s*<username>(.*?)</username>\s*(?:<impersonated_by>.*?</impersonated_by>\s*)?<description>(.*?)</description>\s*<time>([0-9.]+)</time>#s', $c, $v)
            || isset($seen[$v[3]])) {
            continue;
        }
        $seen[$v[3]] = true;
        $r['config_changes_count']++;
        if (count($r['config_changes']) < 25) {
            $r['config_changes'][] = ['time' => gmdate('c', (int)$v[3]), 'user' => clean(html_entity_decode($v[1]), 80),
                'change' => clean(functional_path(html_entity_decode($v[2])), 160)];
        }
    }
    return $r;
}

function summary()
{
    $boot = null;
    if (preg_match('/sec = (\d+)/', (string)shell_exec('/sbin/sysctl -n kern.boottime 2>/dev/null'), $m)) {
        $boot = (int)$m[1];
    }
    $ver = null;
    foreach (['/usr/local/opnsense/version/core'] as $vf) {
        $j = @json_decode((string)@file_get_contents($vf), true);
        if (is_array($j) && !empty($j['product_version'])) {
            $ver = clean($j['product_version'], 40);
        }
    }
    return [
        'schema' => SCHEMA,
        'features' => features_summary(),
        'generated' => gmdate('c'),
        'period_days' => intdiv(WINDOW, 86400),
        'period_from' => gmdate('c', durg_from()),
        'period_to' => gmdate('c', durg_to()),
        'product_version' => $ver,
        'uptime_s' => $boot ? time() - $boot : null,
        'ids' => ($ids = ids_summary()),
        'apps' => $ids['apps'],
        'ai' => ai_summary(),
        'components' => components_summary(),
        'av' => av_summary(),
        'integrity' => integrity_summary(),
        'logins' => logins_summary(),
        'cert' => cert_summary(),
        'disk' => disk_summary(),
        'pf' => pf_summary(),
        // kit 142: in every summary (dashboard widgets and DURG-CMS read the cached one)
        'vpn' => vpn_summary(),
        'proxy' => proxy_summary(),
        'dns' => dns_summary(),
        'evidence' => evidence_summary(),
    ] + (REPORT ? ['blocked_by_day' => blocked_by_day(), 'previous' => previous_period(), 'custom_range' => CUSTOM_RANGE] : []);
}

$fresh = in_array('--fresh', $argv ?? [], true);
if (WINDOW !== 86400 || REPORT) {
    // a report period: computed every time, never cached
    echo json_encode(summary(), JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR) . "\n";
    exit(0);
}
if (!$fresh && is_file(CACHE_FILE) && time() - filemtime(CACHE_FILE) < CACHE_TTL) {
    $c = @file_get_contents(CACHE_FILE);
    if ($c !== false && json_decode($c) !== null) {
        echo $c;
        exit(0);
    }
}
$lock = @fopen(CACHE_FILE . '.lock', 'c');
if ($lock) {
    flock($lock, LOCK_EX);
    // another run may have refreshed the cache while this one waited
    if (!$fresh && is_file(CACHE_FILE) && time() - filemtime(CACHE_FILE) < CACHE_TTL) {
        echo file_get_contents(CACHE_FILE);
        exit(0);
    }
}
$json = json_encode(summary(), JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR) . "\n";
$tmp = CACHE_FILE . '.new';
if (@file_put_contents($tmp, $json) !== false) {
    @chmod($tmp, 0600);
    @rename($tmp, CACHE_FILE);
}
echo $json;
