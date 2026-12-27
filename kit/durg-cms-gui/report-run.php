#!/usr/local/bin/php
<?php

/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * DURG-FW kit 142: Security report backend (configd "durgcms report ...").
 *
 *   report-run.php make <days|from:to> <user> [manual|scheduled]   make a report, archive it, log its fingerprint
 *   report-run.php list                                            the archive (newest first), JSON
 *   report-run.php get <id>                                        one archived report: {report, fingerprint}
 *   report-run.php schedule                                        cron (hourly): make and deliver a scheduled report when due
 *
 * The report text is the status summary as JSON with < > & ' written as \u escapes (TR-141-01 F6: the web API
 * HTML-escapes them in answers to browsers). Its SHA-256 is the fingerprint: shown on the page and in the CSV,
 * written to the system log with the user, stored with the report. A saved report whose SHA-256 equals a
 * logged fingerprint is unchanged. The archive keeps the newest 30 reports (/var/db/durg-reports, root only).
 * Delivery of scheduled reports: archive (DURG-CMS collects them), a summary line with the fingerprint in the
 * system log (forwarded to the remote log destinations, TLS ones included), e-mail with the report attached.
 * Kit 143: e-mail through any provider's mail server (STARTTLS/TLS, AUTH PLAIN or LOGIN as the server offers),
 * on demand (test message; an archived report), and an outbox: a mail that cannot be sent is kept and tried again
 * every hour until the mail server takes it or the retry time (retry_hours) is over.
 */

require_once('script/load_phalcon.php');

use OPNsense\Core\Config;

const ARCHIVE = '/var/db/durg-reports';
const KEEP = 30;
const SUMMARY = '/usr/local/opnsense/scripts/durg/status-summary.php';
const OUTBOX = ARCHIVE . '/outbox';

function out($v)
{
    echo json_encode($v, JSON_UNESCAPED_SLASHES) . "\n";
    exit(0);
}

function fail($msg)
{
    out(['status' => 'failed', 'message' => $msg]);
}

function logline($msg)
{
    openlog('durg-report', LOG_PID, LOG_DAEMON);
    syslog(LOG_NOTICE, preg_replace('/[^\x20-\x7e]/', '', $msg));
    closelog();
}

function cfgnode()
{
    $c = Config::getInstance()->object();
    return isset($c->OPNsense->DurgCms->schedule) ? $c->OPNsense->DurgCms->schedule : null;
}

/* the summary for <days> or <from:to>, as the canonical report text */
function make_text($period)
{
    if (preg_match('/^(\d{4}-\d{2}-\d{2}):(\d{4}-\d{2}-\d{2})$/', $period, $m)) {
        $args = '--report --from=' . $m[1] . ' --to=' . $m[2];
    } elseif (in_array((int)$period, [1, 7, 30], true)) {
        $args = '--report --days=' . (int)$period;
    } else {
        return null;
    }
    $r = json_decode((string)shell_exec('/usr/local/bin/php ' . SUMMARY . ' ' . $args . ' 2>/dev/null'), true);
    if (!is_array($r) || !isset($r['schema'])) {
        return null;
    }
    return json_encode($r, JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS);
}

function index_read()
{
    $j = @json_decode((string)@file_get_contents(ARCHIVE . '/index.json'), true);
    return is_array($j) ? $j : [];
}

function index_write($idx)
{
    $t = ARCHIVE . '/.index.json.new';
    file_put_contents($t, json_encode(array_values($idx), JSON_UNESCAPED_SLASHES));
    chmod($t, 0600);
    rename($t, ARCHIVE . '/index.json');
}

function archive($text, $fp, $user, $source)
{
    if (!is_dir(ARCHIVE)) {
        mkdir(ARCHIVE, 0700, true);
    }
    $r = json_decode($text, true);
    $id = gmdate('Ymd\THis\Z') . '-' . substr($fp, 0, 8);
    file_put_contents(ARCHIVE . "/$id.json", $text);
    chmod(ARCHIVE . "/$id.json", 0600);
    $idx = index_read();
    array_unshift($idx, ['id' => $id, 'generated' => $r['generated'] ?? gmdate('c'), 'from' => $r['period_from'] ?? null,
        'to' => $r['period_to'] ?? null, 'days' => $r['period_days'] ?? null, 'sha256' => $fp, 'user' => $user,
        'source' => $source, 'size' => strlen($text)]);
    foreach (array_slice($idx, KEEP) as $old) {
        @unlink(ARCHIVE . '/' . basename($old['id']) . '.json');
        @unlink(OUTBOX . '/' . basename($old['id']) . '.json');
    }
    index_write(array_slice($idx, 0, KEEP));
    return $id;
}

function figures($text)
{
    $r = json_decode($text, true) ?: [];
    $a = $r['ids']['alerts_24h'] ?? [];
    return sprintf('IDS alerts %d (blocked %d), firewall blocks %d, antivirus detections %d, failed logins %d, '
        . 'proxy refusals %d, configuration changes %d, self-test: %s',
        $a['total'] ?? 0, $a['blocked'] ?? 0, $r['pf']['blocked_logged_24h'] ?? 0, $r['av']['detections_24h'] ?? 0,
        $r['logins']['failed_24h'] ?? 0, $r['proxy']['denied'] ?? 0, $r['evidence']['config_changes_count'] ?? 0,
        $r['evidence']['selftest'] ?? 'unknown');
}

/* minimal SMTP client (STARTTLS or implicit TLS, AUTH LOGIN), one message with the report attached */
function smtp_send($s, $to, $subject, $body, $attname, $attdata)
{
    $host = (string)$s->smtp_host;
    $port = (int)(string)$s->smtp_port ?: 587;
    $sec = (string)$s->smtp_security;
    $ctx = stream_context_create(['ssl' => ['verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => $host]]);
    $fp = @stream_socket_client(($sec === 'tls' ? 'tls://' : 'tcp://') . $host . ':' . $port, $en, $es, 20,
        STREAM_CLIENT_CONNECT, $ctx);
    if (!$fp) {
        return "cannot connect to $host:$port ($es)";
    }
    stream_set_timeout($fp, 30);
    $rd = function () use ($fp) {
        $r = '';
        while (($l = fgets($fp, 1024)) !== false) {
            $r .= $l;
            if (strlen($l) < 4 || $l[3] !== '-') {
                break;
            }
        }
        return $r;
    };
    $cmd = function ($c, $ok) use ($fp, $rd) {
        if ($c !== null) {
            fwrite($fp, $c . "\r\n");
        }
        $r = $rd();
        if (!in_array((int)substr($r, 0, 3), (array)$ok, true)) {
            throw new \Exception(trim(preg_replace('/\s+/', ' ', substr($r, 0, 120))) ?: 'no answer');
        }
        return $r;
    };
    try {
        $cmd(null, 220);
        $me = gethostname() ?: 'durg-fw';
        $caps = $cmd("EHLO $me", 250);
        if ($sec === 'starttls') {
            if (!preg_match('/^250[ -]STARTTLS/mi', $caps)) {
                throw new \Exception('the mail server does not offer STARTTLS');
            }
            $cmd('STARTTLS', 220);
            if (!stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT)) {
                throw new \Exception('TLS negotiation failed (certificate of ' . $host . ' not trusted or wrong name?)');
            }
            $caps = $cmd("EHLO $me", 250);
        }
        if ((string)$s->smtp_user !== '') {
            // providers differ: use PLAIN when offered, else LOGIN (both only inside TLS)
            $user = (string)$s->smtp_user;
            $pass = (string)$s->smtp_password;
            if (preg_match('/^250[ -]AUTH[ =][^\r\n]*\bPLAIN\b/mi', $caps)) {
                $cmd('AUTH PLAIN ' . base64_encode("\0" . $user . "\0" . $pass), 235);
            } elseif (preg_match('/^250[ -]AUTH[ =][^\r\n]*\bLOGIN\b/mi', $caps)) {
                $cmd('AUTH LOGIN', 334);
                $cmd(base64_encode($user), 334);
                $cmd(base64_encode($pass), 235);
            } else {
                throw new \Exception('the mail server offers no PLAIN or LOGIN authentication (an OAuth-only account needs an app password or an SMTP relay)');
            }
        }
        $from = (string)$s->email_from;
        $cmd("MAIL FROM:<$from>", 250);
        foreach ($to as $rcpt) {
            $cmd("RCPT TO:<$rcpt>", [250, 251]);
        }
        $cmd('DATA', 354);
        $b = 'durg-' . bin2hex(random_bytes(8));
        $msg = "From: <$from>\r\nMessage-ID: <$b@" . preg_replace('/[^A-Za-z0-9.-]/', '', $me) . ">\r\nTo: " . implode(', ', array_map(fn($x) => "<$x>", $to)) . "\r\nSubject: $subject\r\n"
            . 'Date: ' . date('r') . "\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"$b\"\r\n\r\n"
            . "--$b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" . str_replace("\n", "\r\n", $body) . "\r\n"
            . ($attname === null ? '' : "--$b\r\nContent-Type: application/json; name=\"$attname\"\r\nContent-Disposition: attachment; filename=\"$attname\"\r\n"
            . "Content-Transfer-Encoding: base64\r\n\r\n" . chunk_split(base64_encode($attdata))) . "--$b--\r\n";
        $cmd(preg_replace('/^\./m', '..', $msg) . "\r\n.", 250);
        $cmd('QUIT', [221, 250]);
        fclose($fp);
        return null;
    } catch (\Exception $e) {
        fclose($fp);
        return $e->getMessage();
    }
}

/* recipients and settings check; returns [list, error] */
function mail_settings($s)
{
    if ($s === null) {
        return [[], 'e-mail settings incomplete'];
    }
    $to = array_values(array_filter(array_map('trim', explode(',', (string)$s->email_to)),
        fn($x) => filter_var($x, FILTER_VALIDATE_EMAIL)));
    if (!$to || (string)$s->smtp_host === '' || !filter_var((string)$s->email_from, FILTER_VALIDATE_EMAIL)) {
        return [$to, 'e-mail settings incomplete (recipients, sender and mail server are needed)'];
    }
    return [$to, null];
}

/* send one archived report; null = sent */
function mail_report($s, $id, $to)
{
    $text = @file_get_contents(ARCHIVE . "/$id.json");
    if ($text === false) {
        return 'the report is no longer in the archive';
    }
    $r = json_decode($text, true);
    $fp = hash('sha256', $text);
    $span = substr((string)($r['period_from'] ?? ''), 0, 10) . ' to ' . substr((string)($r['period_to'] ?? ''), 0, 10);
    $host = gethostname() ?: 'firewall';
    return smtp_send($s, $to, 'DURG-FW Security report ' . $span . ' (' . $host . ')',
        "Security report of $host, $span.\n\n" . figures($text)
        . "\n\nReport fingerprint (SHA-256 of the attached file): $fp\nThe same fingerprint is in the system log of the firewall.\n",
        "durg-fw-security-report-$id.json", $text);
}

function outbox_read()
{
    $o = [];
    foreach (glob(OUTBOX . '/*.json') ?: [] as $f) {
        $j = json_decode((string)file_get_contents($f), true);
        if (is_array($j) && isset($j['id'])) {
            $o[] = $j;
        }
    }
    usort($o, fn($a, $b) => strcmp($a['queued'], $b['queued']));
    return $o;
}

function outbox_put($e)
{
    if (!is_dir(OUTBOX)) {
        mkdir(OUTBOX, 0700, true);
    }
    file_put_contents(OUTBOX . '/' . basename($e['id']) . '.json', json_encode($e, JSON_UNESCAPED_SLASHES));
    chmod(OUTBOX . '/' . basename($e['id']) . '.json', 0600);
}

/* deliver now; on failure keep it in the outbox (unless retries are off) */
function deliver($s, $id, $to, $why)
{
    $err = mail_report($s, $id, $to);
    if ($err === null) {
        @unlink(OUTBOX . "/$id.json");
        logline("Security report $id: e-mail sent to " . implode(', ', $to) . " ($why)");
        return 'sent';
    }
    $hours = (int)(string)($s->retry_hours ?? 24);
    if ($hours > 0 && $err !== 'the report is no longer in the archive') {
        $old = @json_decode((string)@file_get_contents(OUTBOX . "/$id.json"), true) ?: [];
        outbox_put(['id' => $id, 'to' => $to, 'queued' => $old['queued'] ?? gmdate('c'), 'attempts' => ($old['attempts'] ?? 0) + 1,
            'last_error' => $err, 'last_try' => gmdate('c'), 'why' => $why]);
        logline("Security report $id: e-mail NOT sent ($why): $err - kept in the outbox, tried again every hour for up to $hours h");
        return 'queued: ' . $err;
    }
    @unlink(OUTBOX . "/$id.json");
    logline("Security report $id: e-mail NOT sent ($why): $err");
    return $err;
}

/* hourly: try the outbox again; give up after retry_hours */
function outbox_run($s)
{
    $done = [];
    foreach (outbox_read() as $e) {
        $hours = (int)(string)($s->retry_hours ?? 24);
        if ($hours <= 0 || time() - strtotime($e['queued']) > $hours * 3600) {
            @unlink(OUTBOX . '/' . basename($e['id']) . '.json');
            logline('Security report ' . $e['id'] . ': e-mail given up after ' . $e['attempts'] . ' attempts (last error: ' . $e['last_error'] . ')');
            $done[$e['id']] = 'given up';
            continue;
        }
        [$to, $err] = mail_settings($s);
        $done[$e['id']] = $err === null ? deliver($s, $e['id'], $to, 'retry') : $err;
    }
    return $done;
}

$cmd = $argv[1] ?? '';
if ($cmd === 'make') {
    $user = preg_replace('/[^A-Za-z0-9@._-]/', '', (string)($argv[3] ?? '')) ?: 'unknown';
    $source = ($argv[4] ?? '') === 'scheduled' ? 'scheduled' : 'manual';
    $text = make_text((string)($argv[2] ?? ''));
    if ($text === null) {
        fail('no report (period must be 1, 7 or 30 days or from:to within 31 days)');
    }
    $fp = hash('sha256', $text);
    $id = archive($text, $fp, $user, $source);
    $r = json_decode($text, true);
    logline(sprintf('Security report (%s to %s) generated, sha256 %s (user %s, %s, archive %s)',
        substr((string)($r['period_from'] ?? ''), 0, 10), substr((string)($r['period_to'] ?? ''), 0, 10), $fp, $user, $source, $id));
    out(['status' => 'ok', 'id' => $id, 'fingerprint' => $fp, 'report' => $text]);
} elseif ($cmd === 'list') {
    out(['status' => 'ok', 'reports' => index_read()]);
} elseif ($cmd === 'get') {
    $id = (string)($argv[2] ?? '');
    if (!preg_match('/^\d{8}T\d{6}Z-[0-9a-f]{8}$/', $id) || !is_file(ARCHIVE . "/$id.json")) {
        fail('no such report');
    }
    $text = (string)file_get_contents(ARCHIVE . "/$id.json");
    $meta = current(array_filter(index_read(), fn($x) => $x['id'] === $id)) ?: [];
    out(['status' => 'ok', 'id' => $id, 'fingerprint' => hash('sha256', $text), 'stored_sha256' => $meta['sha256'] ?? null,
        'meta' => $meta, 'report' => $text]);
} elseif ($cmd === 'outbox') {
    out(['status' => 'ok', 'outbox' => outbox_read()]);
} elseif ($cmd === 'mail' || $cmd === 'mailtest') {
    $user = preg_replace('/[^A-Za-z0-9@._:-]/', '', (string)($argv[$cmd === 'mail' ? 3 : 2] ?? '')) ?: 'unknown';
    $s = cfgnode();
    [$to, $err] = mail_settings($s);
    if ($err !== null) {
        fail($err);
    }
    if ($cmd === 'mailtest') {
        $host = gethostname() ?: 'firewall';
        $err = smtp_send($s, $to, "DURG-FW test e-mail ($host)", "This is a test e-mail from the firewall $host, sent by $user.\n"
            . "Scheduled Security reports will reach these recipients through this mail server.\n", null, null);
        logline('test e-mail ' . ($err === null ? 'sent to ' . implode(', ', $to) : 'NOT sent: ' . $err) . " (user $user)");
        out($err === null ? ['status' => 'ok', 'message' => 'sent to ' . implode(', ', $to)] : ['status' => 'failed', 'message' => $err]);
    }
    $id = (string)($argv[2] ?? '');
    if (!preg_match('/^\d{8}T\d{6}Z-[0-9a-f]{8}$/', $id) || !is_file(ARCHIVE . "/$id.json")) {
        fail('no such report');
    }
    $r = deliver($s, $id, $to, "user $user");
    out(['status' => $r === 'sent' ? 'ok' : (strpos($r, 'queued') === 0 ? 'queued' : 'failed'), 'message' => $r]);
} elseif ($cmd === 'schedule') {
    $s = cfgnode();
    $retried = $s === null ? [] : outbox_run($s);
    if ($s === null || (string)$s->enabled !== '1') {
        out(['status' => 'ok', 'message' => 'no schedule', 'outbox' => $retried]);
    }
    $hour = (int)(string)$s->hour;
    $weekly = (string)$s->frequency === 'weekly';
    $now = time();
    // due: the scheduled hour (local time) has passed today (daily) or this Monday (weekly), and that slot has no report yet
    $slot = mktime($hour, 0, 0, (int)date('n', $now), (int)date('j', $now) - ($weekly ? ((int)date('N', $now) - 1) : 0), (int)date('Y', $now));
    if ($slot > $now) {
        $slot -= $weekly ? 7 * 86400 : 86400;
    }
    $lastf = ARCHIVE . '/.last-scheduled';
    if ((int)@file_get_contents($lastf) >= $slot) {
        out(['status' => 'ok', 'message' => 'not due', 'outbox' => $retried]);
    }
    $days = (string)$s->period;
    $text = make_text($days);
    if ($text === null) {
        logline('scheduled Security report: the report could not be made');
        fail('report failed');
    }
    if (!is_dir(ARCHIVE)) {
        mkdir(ARCHIVE, 0700, true);
    }
    file_put_contents($lastf, (string)$slot);
    $fp = hash('sha256', $text);
    $id = archive($text, $fp, 'scheduler', 'scheduled');
    $r = json_decode($text, true);
    $span = substr((string)($r['period_from'] ?? ''), 0, 10) . ' to ' . substr((string)($r['period_to'] ?? ''), 0, 10);
    // always logged; with "send to log destinations" the line carries the key figures as well
    logline(sprintf('scheduled Security report (%s) generated, sha256 %s (archive %s)%s', $span, $fp, $id,
        (string)$s->syslog === '1' ? '; ' . figures($text) : ''));
    $res = ['status' => 'ok', 'id' => $id, 'fingerprint' => $fp, 'outbox' => $retried];
    if ((string)$s->email === '1') {
        [$to, $err] = mail_settings($s);
        if ($err !== null) {
            logline('scheduled Security report ' . $id . ': e-mail NOT sent: ' . $err);
            $res['email'] = $err;
        } else {
            $res['email'] = deliver($s, $id, $to, 'scheduled');
        }
    }
    out($res);
}
fail('usage: report-run.php make|list|get|schedule|mail|mailtest|outbox');
