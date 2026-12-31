#!/usr/local/bin/php
<?php

/*
 * DURG-FW kit 144: changes from DURG-CMS that go back by themselves (API: api/durgcms/safeapply).
 *
 *   safeapply.php begin SECONDS BY   saves the aliases, firewall rules and NAT of this unit and starts the clock
 *   safeapply.php confirm ID BY      the new rules work: nothing is taken back
 *   safeapply.php cancel ID BY       takes the changes back now
 *   safeapply.php status [ID]        the pending change, or the result of a finished one
 *   safeapply.php tick               every minute from cron: takes back what was not confirmed in time
 *   safeapply.php boot               early at boot: an unconfirmed change does not survive a restart
 *
 * DURG-CMS calls begin, sends and applies its changes with the normal API, opens a NEW connection and confirms. When
 * the changes cut the connection, the confirmation never arrives and the unit restores the three sections. Only
 * these sections are restored; the rest of the configuration stays as it is. A change made on the unit itself to one of them
 * during the window is taken back too: it stays in the configuration history (System: Configuration: History).
 *
 * One change at a time. While one is pending, the configuration is not synchronised to the HA partner
 * (rc.filter_synchronize). State: /var/db/durg-safeapply (0700, root); it holds a part of the configuration.
 */

if (!defined('DURG_SA_TEST')) {
    require_once('script/load_phalcon.php');
    define('DURG_SA_DIR', '/var/db/durg-safeapply');
    define('DURG_SA_CONFIGCTL', '/usr/local/sbin/configctl');
    define('DURG_SA_FILTER', '/usr/local/etc/rc.filter_configure');
    define('DURG_SA_CRON', '/bin/pgrep -x cron');
}

use OPNsense\Core\Config;

const SA_MIN = 60;
const SA_MAX = 900;
const SA_KEEP = 172800;                 /* results stay 2 days */
const SA_SECTIONS = ['OPNsense/Firewall/Alias', 'OPNsense/Firewall/Filter', 'nat', 'filter'];

function sa_log($msg)
{
    openlog('durg-safeapply', LOG_PID, LOG_AUTH);
    syslog(LOG_NOTICE, $msg);
}

function sa_clean($s)
{
    return substr(preg_replace('/[^\x20-\x7e]/', '', (string)$s), 0, 120);
}

function sa_write($file, $data)
{
    $tmp = $file . '.new';
    if (@file_put_contents($tmp, json_encode($data, JSON_UNESCAPED_SLASHES)) === false) {
        return false;
    }
    chmod($tmp, 0600);
    if (function_exists('fsync') && ($h = @fopen($tmp, 'r+'))) {
        fsync($h);                      /* a power failure right after begin must find the saved sections */
        fclose($h);
    }
    return rename($tmp, $file);
}

function sa_read($file)
{
    $r = json_decode((string)@file_get_contents($file), true);
    return is_array($r) ? $r : null;
}

function sa_pending()
{
    return sa_read(DURG_SA_DIR . '/pending.json');
}

function sa_node($dom, $path)
{
    $n = $dom->documentElement;
    foreach (explode('/', $path) as $name) {
        $next = null;
        foreach ($n->childNodes as $c) {
            if ($c->nodeType === XML_ELEMENT_NODE && $c->nodeName === $name) {
                $next = $c;
                break;
            }
        }
        if ($next === null) {
            return null;
        }
        $n = $next;
    }
    return $n;
}

/* the sections as text; null when the section is not in the configuration */
function sa_sections($dom)
{
    $r = [];
    foreach (SA_SECTIONS as $p) {
        $n = sa_node($dom, $p);
        $r[$p] = $n === null ? null : $dom->saveXML($n);
    }
    return $r;
}

/* puts the saved sections back; true when something was different */
function sa_restore_sections($dom, $saved)
{
    $changed = false;
    $now = sa_sections($dom);
    foreach (SA_SECTIONS as $p) {
        $want = $saved[$p] ?? null;
        if (($now[$p] ?? null) === $want) {
            continue;
        }
        $changed = true;
        $old = sa_node($dom, $p);
        if ($want === null) {
            $old->parentNode->removeChild($old);
            continue;
        }
        $f = new DOMDocument();
        if (!$f->loadXML($want, LIBXML_NONET)) {
            throw new Exception('the saved section ' . $p . ' cannot be read');
        }
        $new = $dom->importNode($f->documentElement, true);
        if ($old !== null) {
            $old->parentNode->replaceChild($new, $old);
        } else {
            $parent = strrpos($p, '/') === false ? $dom->documentElement : sa_node($dom, substr($p, 0, strrpos($p, '/')));
            if ($parent === null) {
                throw new Exception('no place for the section ' . $p);
            }
            $parent->appendChild($new);
        }
    }
    return $changed;
}

function sa_reload()
{
    $bad = [];
    /* the steps and order of Firewall: Aliases: Apply (AliasController reconfigureAction) */
    foreach (['filter reload skip_alias', 'template reload OPNsense/Filter', 'filter refresh_aliases'] as $c) {
        $o = [];
        exec(DURG_SA_CONFIGCTL . ' ' . $c . ' 2>&1', $o, $rc);
        $out = implode(' ', $o);
        if ($rc !== 0 && strpos($c, 'filter reload') === 0) {
            exec(DURG_SA_FILTER . ' 2>&1', $o, $rc);        /* configd does not answer: load the rules directly */
            $out = implode(' ', $o);
        }
        if ($rc !== 0 || preg_match('/error|not allowed|failed/i', $out)) {
            $bad[] = $c . ': ' . sa_clean($out);
        }
    }
    return $bad;
}

function sa_finish($p, $state, $msg)
{
    $id = $p['id'];
    unset($p['sections']);
    sa_write(DURG_SA_DIR . '/result-' . $id . '.json', ['state' => $state, 'message' => $msg, 'finished' => time()] + $p);
    @unlink(DURG_SA_DIR . '/pending.json');
    sa_log("change $id: $state" . ($msg !== '' ? " ($msg)" : '') . ', started by ' . $p['by']);
}

/* the pending file stays until everything is done: an interrupted run is repeated by the next tick */
function sa_rollback($p, $why, $reload = true)
{
    $cfg = Config::getInstance();
    $cfg->lock();
    $dom = dom_import_simplexml($cfg->object())->ownerDocument;
    $changed = sa_restore_sections($dom, $p['sections']);
    if ($changed) {
        $cfg->save(['username' => '(durg-safeapply)', 'description' => 'DURG-CMS change ' . $p['id'] . ' taken back: ' . $why]);
    }
    $cfg->unlock();
    $bad = $reload ? sa_reload() : [];
    sa_finish($p, 'rolled_back', $why . ($changed ? '' : '; nothing had been changed') . ($bad ? '; reload: ' . implode('; ', $bad) : ''));
}

function sa_view($p)
{
    return ['id' => $p['id'], 'state' => 'pending', 'started' => $p['started'], 'deadline' => $p['deadline'], 'remaining' => max(0, $p['deadline'] - time())];
}

function sa_begin($seconds, $by)
{
    $n = (int)$seconds;
    if (!ctype_digit((string)$seconds) || $n < SA_MIN || $n > SA_MAX) {
        return ['status' => 'failed', 'message' => 'seconds must be ' . SA_MIN . ' to ' . SA_MAX];
    }
    if (sa_pending() !== null || is_file(DURG_SA_DIR . '/pending.json')) {
        return ['status' => 'failed', 'message' => 'another change waits for its confirmation'];
    }
    exec(DURG_SA_CRON . ' 2>/dev/null', $o, $rc);
    if ($rc !== 0) {
        return ['status' => 'failed', 'message' => 'cron does not run on this firewall: it could not take the change back'];
    }
    foreach (glob(DURG_SA_DIR . '/result-*.json') ?: [] as $f) {
        if (time() - filemtime($f) > SA_KEEP) {
            unlink($f);
        }
    }
    $cfg = Config::getInstance();
    $cfg->lock();                        /* reads the configuration as it is now */
    $dom = dom_import_simplexml($cfg->object())->ownerDocument;
    $cfg->unlock();
    $p = ['id' => bin2hex(random_bytes(16)), 'by' => sa_clean($by), 'started' => time(), 'deadline' => time() + $n, 'sections' => sa_sections($dom)];
    if (!sa_write(DURG_SA_DIR . '/pending.json', $p)) {
        return ['status' => 'failed', 'message' => 'the current rules cannot be saved (disk full?)'];
    }
    sa_log("change {$p['id']}: started by {$p['by']}, taken back in $n seconds unless confirmed");
    return ['status' => 'ok'] + sa_view($p);
}

function sa_main($argv)
{
    if (!is_dir(DURG_SA_DIR) && !@mkdir(DURG_SA_DIR, 0700, true)) {
        return ['status' => 'failed', 'message' => 'cannot create ' . DURG_SA_DIR];
    }
    $lock = fopen(DURG_SA_DIR . '/lock', 'c');
    flock($lock, LOCK_EX);
    $cmd = $argv[1] ?? '';
    $p = sa_pending();
    switch ($cmd) {
        case 'begin':
            return sa_begin($argv[2] ?? '', $argv[3] ?? '?');
        case 'confirm':
        case 'cancel':
            if ($p === null || !hash_equals($p['id'], (string)($argv[2] ?? ''))) {
                return ['status' => 'failed', 'message' => 'no pending change with this id'];
            }
            if ($cmd === 'cancel') {
                sa_rollback($p, 'cancelled by ' . sa_clean($argv[3] ?? '?'));
                return ['status' => 'ok', 'state' => 'rolled_back'];
            }
            if (time() >= $p['deadline']) {
                sa_rollback($p, 'the confirmation came too late');
                return ['status' => 'failed', 'message' => 'too late: the change was taken back', 'state' => 'rolled_back'];
            }
            sa_finish($p, 'confirmed', 'confirmed by ' . sa_clean($argv[3] ?? '?'));
            return ['status' => 'ok', 'state' => 'confirmed'];
        case 'status':
            $id = (string)($argv[2] ?? '');
            if ($p !== null && ($id === '' || $id === '-' || $id === $p['id'])) {
                return ['status' => 'ok'] + sa_view($p);
            }
            $r = preg_match('/^[0-9a-f]{32}$/', $id) ? sa_read(DURG_SA_DIR . '/result-' . $id . '.json') : null;
            return ['status' => 'ok', 'state' => $r['state'] ?? 'none', 'message' => $r['message'] ?? ''];
        case 'tick':
        case 'boot':
            if ($p === null) {
                if (is_file(DURG_SA_DIR . '/pending.json')) {
                    rename(DURG_SA_DIR . '/pending.json', DURG_SA_DIR . '/damaged.json');
                    sa_log('the record of a pending change is damaged and was set aside; the rules were not changed');
                }
                return ['status' => 'ok', 'state' => 'none'];
            }
            /* a clock set back (time server after a boot) must not extend the window */
            if ($cmd === 'boot' || time() >= $p['deadline'] || time() < $p['started'] - 60) {
                sa_rollback($p, $cmd === 'boot' ? 'the firewall restarted before the confirmation' : 'not confirmed in time', $cmd !== 'boot');
                return ['status' => 'ok', 'state' => 'rolled_back'];
            }
            return ['status' => 'ok'] + sa_view($p);
    }
    return ['status' => 'failed', 'message' => 'unknown command'];
}

if (!defined('DURG_SA_TEST')) {
    try {
        $r = sa_main($argv);
    } catch (Throwable $e) {
        sa_log('failed: ' . sa_clean($e->getMessage()));
        $r = ['status' => 'failed', 'message' => sa_clean($e->getMessage())];
    }
    echo json_encode($r, JSON_UNESCAPED_SLASHES) . "\n";
    exit(0);                            /* configd drops the output of a script that ends with an error */
}
