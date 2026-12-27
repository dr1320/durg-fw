#!/usr/local/bin/php
<?php
/*
 * cms-gui.php - backend of the web GUI page System: DURG-CMS (DURG-FW kit .47).
 *
 * Installed as /usr/local/opnsense/scripts/durg/cms-gui.php and run by configd as root:
 *     configctl durgcms gui <action> <request>
 * <action>  status | interfaces | enroll | renew | update-access | revoke | cert | download | purge
 * <request> base64 of a JSON object with the form fields ("-" when the action takes none)
 *
 * Every change is made by /usr/local/sbin/durg-cms-enroll, the same command an administrator
 * runs on the console, so the GUI and the CLI cannot drift apart. The command is started
 * with an argument array (no shell). Prints one JSON object.
 *
 * Enrollment files are written to OUTBOX (root only) and handed to the browser once by
 * "download", which deletes the file. Files never downloaded are deleted after 24 hours
 * ("purge", run by every action and hourly from cron).
 */

const ENROLL = '/usr/local/sbin/durg-cms-enroll';
const OUTBOX = '/var/db/durg-cms/outbox';
const WORK = '/var/db/durg-cms/work';
const MAX_AGE = 86400;
const FILE_RE = '/^durg-cms-enroll-[A-Za-z0-9_-]{1,32}-[0-9]{8}(-[0-9]{6})?\.(p7m|txt)$/';

function out($a)
{
    echo json_encode($a, JSON_UNESCAPED_SLASHES) . "\n";
    exit(0);
}

function fail($msg)
{
    out(['status' => 'failed', 'rc' => 2, 'output' => $msg]);
}

function ascii($s, $max)
{
    $s = (string)$s;
    return (strlen($s) <= $max && !preg_match('/[^ -~]/', $s)) ? $s : null;
}

function ensure_dirs()
{
    foreach (['/var/db/durg-cms', OUTBOX, WORK] as $d) {
        if (!is_dir($d)) {
            @mkdir($d, 0700, true);
        }
        @chmod($d, 0700);
    }
}

function purge()
{
    $n = 0;
    foreach (glob(OUTBOX . '/*') ?: [] as $f) {
        if (is_file($f) && filemtime($f) < time() - MAX_AGE) {
            @unlink($f);
            $n++;
        }
    }
    foreach (glob(WORK . '/*') ?: [] as $f) {
        if (is_file($f) && filemtime($f) < time() - 3600) {
            @unlink($f);
        }
    }
    if ($n > 0) {
        syslog(LOG_NOTICE, 'durg-cms-gui: ' . $n . ' enrollment file(s) older than 24 hours deleted, never downloaded');
    }
}

function outbox_list()
{
    $files = [];
    foreach (glob(OUTBOX . '/*') ?: [] as $f) {
        $b = basename($f);
        if (is_file($f) && preg_match(FILE_RE, $b)) {
            $files[] = ['name' => $b, 'size' => filesize($f), 'created' => gmdate('Y-m-d H:i', filemtime($f)) . ' UTC',
                'expires' => gmdate('Y-m-d H:i', filemtime($f) + MAX_AGE) . ' UTC',
                'sha256_16' => substr(hash_file('sha256', $f), 0, 16)];
        }
    }
    return $files;
}

/* runs durg-cms-enroll with an argument array; returns [rc, combined output] */
function run_enroll(array $args)
{
    $cmd = array_merge([ENROLL], $args);
    $env = ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin', 'HOME' => '/root'];
    $p = proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, '/', $env);
    if (!is_resource($p)) {
        return [127, 'could not start ' . ENROLL];
    }
    $o = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    $rc = proc_close($p);
    return [$rc, trim((string)$o)];
}

function kv($text)
{
    $r = [];
    foreach (explode("\n", $text) as $l) {
        $p = strpos($l, '=');
        if ($p !== false) {
            $k = substr($l, 0, $p);
            $v = substr($l, $p + 1);
            if (isset($r[$k])) {
                $r[$k] = (array)$r[$k];
                $r[$k][] = $v;
            } else {
                $r[$k] = $v;
            }
        }
    }
    return $r;
}

$action = $argv[1] ?? '';
$raw = $argv[2] ?? '-';
$req = [];
if ($raw !== '-' && $raw !== '') {
    if (strlen($raw) > 65536 || !preg_match('#^[A-Za-z0-9+/=]+$#', $raw)) {
        fail('malformed request');
    }
    $req = json_decode((string)base64_decode($raw, true), true);
    if (!is_array($req)) {
        fail('malformed request');
    }
}
if (!is_executable(ENROLL)) {
    fail('this image has no durg-cms-enroll (built without CMS_GROUP=1)');
}
ensure_dirs();
purge();

/* who: the GUI user and address, for the syslog line of durg-cms-enroll */
$by = ascii($req['by'] ?? '', 120);
$common = [];
if ($by !== null && $by !== '') {
    $common = ['--by', $by];
}
$reason = ascii($req['reason'] ?? '', 200);
if ($reason === null) {
    fail('the reason must be printable ASCII, at most 200 characters');
}
if ($reason !== '') {
    $common = array_merge($common, ['--reason', $reason]);
}

/* the per-site options, shared by enroll and update-access; each value is checked again by durg-cms-enroll */
function access_args($req)
{
    $a = [];
    $addr = ascii($req['cms_address'] ?? '', 4096);
    $ifs = $req['cms_interfaces'] ?? [];
    $ifs = is_array($ifs) ? $ifs : explode(',', (string)$ifs);
    foreach ($ifs as $i) {
        if (!preg_match('/^[a-z][a-z0-9_]{0,31}$/', (string)$i)) {
            fail('bad interface name');
        }
    }
    $ports = (string)($req['cms_ports'] ?? 'gui+ssh');
    if ($addr === null || !in_array($ports, ['gui', 'gui+ssh'], true)) {
        fail('bad DURG-CMS address list or ports');
    }
    $a = array_merge($a, ['--cms-address', $addr, '--cms-ports', $ports]);
    if (!empty($ifs)) {
        $a = array_merge($a, ['--cms-interfaces', implode(',', $ifs)]);
    }
    return $a;
}

switch ($action) {
    case 'purge':
        out(['status' => 'ok']);
        // no break
    case 'status':
        [$rc, $o] = run_enroll(['--status', '--kv']);
        [$rc2, $text] = run_enroll(['--status']);
        out(['status' => $rc === 0 ? 'ok' : 'failed', 'rc' => $rc, 'data' => kv($o), 'text' => $text,
            'outbox' => outbox_list()]);
        // no break
    case 'interfaces':
        $o = shell_exec('/usr/local/bin/php /usr/local/opnsense/scripts/durg/cms-enroll.php interfaces 2>/dev/null');
        $list = [];
        foreach (explode("\n", (string)$o) as $l) {
            if (preg_match('/^if=([a-z][a-z0-9_]*)\|(.*)$/', $l, $m)) {
                $list[] = ['key' => $m[1], 'descr' => $m[2]];
            }
        }
        out(['status' => 'ok', 'interfaces' => $list]);
        // no break
    case 'enroll':
        $args = [];
        $tip = (string)($req['tunnel_ip'] ?? '');
        if (!filter_var($tip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            fail('the management address of this unit must be an IPv4 address');
        }
        $args = ['--tunnel-ip', $tip];
        $tier = (string)($req['tier'] ?? '');
        if (!in_array($tier, ['manage', 'monitor'], true)) {
            fail('tier must be manage or monitor');
        }
        $args = array_merge($args, ['--tier', $tier]);
        $st = (string)($req['site_type'] ?? 'closed');
        if (!in_array($st, ['closed', 'isolated'], true)) {
            fail('site type must be closed or isolated');
        }
        $args = array_merge($args, ['--site-type', $st]);
        $exp = (string)($req['expires'] ?? '');
        if ($exp !== '') {
            if (!preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/', $exp)) {
                fail('expiry must be YYYY-MM-DD');
            }
            $args = array_merge($args, ['--expires', $exp]);
        }
        if (!empty($req['wg'])) {
            foreach (['wg_hub_key' => '--wg-hub-key', 'wg_endpoint' => '--wg-endpoint', 'wg_net' => '--wg-net'] as $k => $opt) {
                $v = ascii($req[$k] ?? '', 300);
                if ($v === null || $v === '') {
                    fail('the tunnel needs the hub public key, the hub endpoint and the tunnel network');
                }
                $args = array_merge($args, [$opt, $v]);
            }
        } else {
            $args[] = '--no-wg';
        }
        if (!empty($req['ignore_cert_mismatch'])) {
            $args[] = '--ignore-cert-mismatch';
        }
        $args = array_merge($args, access_args($req), ['--outdir', OUTBOX], $common);
        $before = array_column(outbox_list(), 'name');
        [$rc, $o] = run_enroll($args);
        $new = array_values(array_diff(array_column(outbox_list(), 'name'), $before));
        out(['status' => $rc === 0 ? 'ok' : 'failed', 'rc' => $rc, 'output' => $o, 'file' => $new[0] ?? '']);
        // no break
    case 'renew':
        $args = ['--renew'];
        $exp = (string)($req['expires'] ?? '');
        if ($exp !== '') {
            if (!preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/', $exp)) {
                fail('expiry must be YYYY-MM-DD');
            }
            $args = array_merge($args, ['--expires', $exp]);
        }
        if (!empty($req['ignore_cert_mismatch'])) {
            $args[] = '--ignore-cert-mismatch';
        }
        $args = array_merge($args, ['--outdir', OUTBOX], $common);
        $before = array_column(outbox_list(), 'name');
        [$rc, $o] = run_enroll($args);
        $new = array_values(array_diff(array_column(outbox_list(), 'name'), $before));
        out(['status' => $rc === 0 ? 'ok' : 'failed', 'rc' => $rc, 'output' => $o, 'file' => $new[0] ?? '']);
        // no break
    case 'update-access':
        [$rc, $o] = run_enroll(array_merge(['--update-access'], access_args($req), $common));
        out(['status' => $rc === 0 ? 'ok' : 'failed', 'rc' => $rc, 'output' => $o]);
        // no break
    case 'revoke':
        [$rc, $o] = run_enroll(array_merge(['--revoke'], $common));
        /* an enrollment file still waiting holds a key that no longer works */
        foreach (glob(OUTBOX . '/*') ?: [] as $f) {
            @unlink($f);
        }
        out(['status' => $rc === 0 ? 'ok' : 'failed', 'rc' => $rc, 'output' => $o]);
        // no break
    case 'cert':
        $pem = (string)($req['pem'] ?? '');
        $fp = (string)($req['fingerprint'] ?? '');
        if (strlen($pem) > 20000 || strpos($pem, '-----BEGIN CERTIFICATE-----') === false) {
            fail('paste or upload one PEM certificate (-----BEGIN CERTIFICATE-----)');
        }
        if (strpos($pem, 'PRIVATE KEY') !== false) {
            fail('this text contains a PRIVATE KEY. Upload only cms-enroll.crt; treat that key as exposed and run on the DURG-CMS host: durgctl enroll-keygen --force');
        }
        if (!preg_match('/^[0-9A-Fa-f: ]{64,100}$/', $fp)) {
            fail('the fingerprint must be the 64 hex digits of the SHA-256 fingerprint (colons allowed)');
        }
        $tmp = WORK . '/cert-' . bin2hex(random_bytes(8)) . '.pem';
        if (file_put_contents($tmp, str_replace("\r", '', $pem)) === false) {
            fail('could not store the certificate for checking');
        }
        chmod($tmp, 0600);
        [$rc, $o] = run_enroll(array_merge(['--enroll-cert', $tmp, '--fingerprint', $fp], $common));
        @unlink($tmp);
        out(['status' => $rc === 0 ? 'ok' : 'failed', 'rc' => $rc, 'output' => $o]);
        // no break
    case 'download':
        $name = (string)($req['name'] ?? '');
        if (!preg_match(FILE_RE, $name) || !is_file(OUTBOX . '/' . $name)) {
            fail('no such enrollment file (it was downloaded already, or deleted after 24 hours)');
        }
        $data = file_get_contents(OUTBOX . '/' . $name);
        if ($data === false) {
            fail('could not read the enrollment file');
        }
        $sha = hash('sha256', $data);
        @unlink(OUTBOX . '/' . $name);
        syslog(LOG_NOTICE, 'durg-cms-gui: enrollment file ' . $name . ' (sha256 ' . substr($sha, 0, 16) . ') downloaded and deleted [by ' . ($by ?: 'gui') . ']');
        out(['status' => 'ok', 'name' => $name, 'data' => base64_encode($data), 'sha256' => $sha]);
        // no break
    default:
        fail('unknown action');
}
