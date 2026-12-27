<?php

/*
 * DURG-FW kit .51: component switches (called only by /usr/local/sbin/durg-features).
 *
 *   features.php get                                   current choice as key=value lines
 *   features.php set ids=off|standard|full apps=0|1 av=0|1 ai=off|detect|llm
 *
 * Every component stays INSTALLED; this only switches it on or off in the configuration, through the
 * models (so defaults and validation apply). Rule sets that are switched off stay on disk (rule library)
 * and are not loaded by Suricata. Output: key=value lines; exit 0 ok, 1 refused.
 */

require_once('script/load_phalcon.php');

use OPNsense\Core\Config;

const STANDARD_SETS = [
    // Emerging Threats: the signature pack's moderate default (durg-sigpack.sh DEFAULT_SETS)
    'botcc.rules', 'botcc.portgrouped.rules', 'ciarmy.rules', 'compromised.rules', 'drop.rules', 'dshield.rules',
    'emerging-attack_response.rules', 'emerging-coinminer.rules', 'emerging-current_events.rules', 'emerging-dos.rules',
    'emerging-exploit.rules', 'emerging-exploit_kit.rules', 'emerging-malware.rules', 'emerging-mobile_malware.rules',
    'emerging-phishing.rules', 'emerging-scada.rules', 'emerging-scan.rules', 'emerging-shellcode.rules',
    'emerging-web_server.rules', 'emerging-web_specific_apps.rules', 'emerging-worm.rules',
    // abuse.ch without the very large URL sets
    'abuse.ch.feodotracker.rules', 'abuse.ch.sslblacklist.rules',
    // kit 142: AI agent attack frameworks (ThreatDefence; the Low-confidence rules are shipped commented out)
    'agentic-attack-detections.rules',
];

function fe_fail($msg)
{
    fwrite(STDERR, 'durg-features: ' . $msg . "\n");
    exit(1);
}

function fe_is_app($f)
{
    return $f === 'durg-appcontrol.rules' || strpos($f, 'opnsense.') === 0;
}

function fe_is_dlp($f)
{
    return strpos($f, 'durg-dlp') === 0;
}

function fe_save($mdl, $label)
{
    $parts = [];
    foreach ($mdl->performValidation() as $m) {
        $parts[] = $m->getField() . ': ' . $m->getMessage();
    }
    if (!empty($parts)) {
        Config::getInstance()->unlock();
        fe_fail($label . ' rejected: ' . implode('; ', $parts));
    }
    $mdl->serializeToConfig(false, true);
}

function fe_model($class)
{
    return class_exists($class) ? new $class() : null;
}

function fe_get()
{
    $out = ['ids' => 'off', 'apps' => '0', 'av' => '0', 'ai' => 'off'];
    if ($ids = fe_model('OPNsense\IDS\IDS')) {
        $on = $nonstd = $app = 0;
        foreach ($ids->files->file->iterateItems() as $f) {
            if ((string)$f->enabled !== '1') {
                continue;
            }
            $n = (string)$f->filename;
            if (fe_is_app($n)) {
                $app++;
            } elseif (!fe_is_dlp($n) && !in_array($n, STANDARD_SETS, true)) {
                $nonstd++;
            }
            $on++;
        }
        if ((string)$ids->general->enabled === '1') {
            $out['ids'] = $nonstd > 0 ? 'full' : 'standard';
        }
        $out['apps'] = ($app > 0 && (string)$ids->general->enabled === '1') ? '1' : '0';
        $out['ids_sets_enabled'] = (string)$on;
        $out['ids_mpm'] = (string)$ids->general->MPMAlgo;
    }
    if ($cl = fe_model('OPNsense\ClamAV\General')) {
        $out['av'] = (string)$cl->enabled === '1' ? '1' : '0';
    }
    if ($ai = fe_model('OPNsense\DurgAI\DurgAI')) {
        if ((string)$ai->general->enabled === '1') {
            $out['ai'] = (string)$ai->general->backend === 'local' ? 'llm' : 'detect';
        }
    } else {
        $out['ai'] = 'missing';
    }
    foreach ($out as $k => $v) {
        echo "$k=$v\n";
    }
}

function fe_set($args)
{
    $want = [];
    foreach ($args as $a) {
        if (!preg_match('/^(ids|apps|av|ai)=([a-z0-9]+)$/', $a, $m)) {
            fe_fail("bad argument '$a'");
        }
        $want[$m[1]] = $m[2];
    }
    $ok = ['ids' => ['off', 'standard', 'full'], 'apps' => ['0', '1'], 'av' => ['0', '1'], 'ai' => ['off', 'detect', 'llm']];
    foreach ($ok as $k => $vals) {
        if (!isset($want[$k]) || !in_array($want[$k], $vals, true)) {
            fe_fail("$k must be one of: " . implode(', ', $vals));
        }
    }
    // application detection is a Suricata rule set: it needs the IDS
    if ($want['apps'] === '1' && $want['ids'] === 'off') {
        $want['ids'] = 'standard';
        echo "note=application detection needs the IDS: IDS profile set to standard\n";
    }

    Config::getInstance()->lock();
    if ($ids = fe_model('OPNsense\IDS\IDS')) {
        $ids->general->enabled = $want['ids'] === 'off' ? '0' : '1';
        if ((string)$ids->general->MPMAlgo === '') {
            $ids->general->MPMAlgo = 'ac-ks';       // far less memory than ac with a large rule set
        }
        // the monitored interfaces: keep a valid choice, else every assigned WAN/LAN
        $ifs = array_filter(explode(',', (string)$ids->general->interfaces));
        $cfg = Config::getInstance()->object();
        $have = [];
        foreach (['wan', 'lan'] as $i) {
            if (isset($cfg->interfaces->$i)) {
                $have[] = $i;
            }
        }
        $ifs = array_values(array_filter($ifs, fn ($i) => isset($cfg->interfaces->$i)));
        // kit 126: at the first application (installer choice) the untouched upstream default "wan" is no
        // administrator choice - monitor LAN too, or LAN hosts are seen only after NAT and application
        // control / $HOME_NET rules miss them (found in the 125 acceptance test, IDS-03/04)
        $first = !file_exists('/conf/durg-features.applied');
        if ((empty($ifs) || ($first && $ifs === ['wan'])) && !empty($have)) {
            $ids->general->interfaces = implode(',', $have);
        }
        $n = 0;
        foreach ($ids->files->file->iterateItems() as $f) {
            $name = (string)$f->filename;
            if (fe_is_dlp($name)) {
                continue;                                  // the DLP policy decides
            }
            if (fe_is_app($name)) {
                $on = $want['apps'] === '1';
            } elseif ($want['ids'] === 'full') {
                $on = true;
            } else {
                $on = in_array($name, STANDARD_SETS, true); // "off" keeps the standard selection for later
            }
            $f->enabled = $on ? '1' : '0';
            $n += $on ? 1 : 0;
        }
        fe_save($ids, 'IDS');
        echo "ids_sets_enabled=$n\n";
    }
    if ($cl = fe_model('OPNsense\ClamAV\General')) {
        $cl->enabled = $want['av'];
        fe_save($cl, 'ClamAV');
    }
    if ($ci = fe_model('OPNsense\CICAP\General')) {
        $ci->enabled = $want['av'];
        fe_save($ci, 'c-icap');
    }
    if ($cav = fe_model('OPNsense\CICAP\Antivirus')) {
        $cav->enable_clamav = $want['av'];
        fe_save($cav, 'c-icap antivirus');
    }
    if ($ai = fe_model('OPNsense\DurgAI\DurgAI')) {
        $ai->general->enabled = $want['ai'] === 'off' ? '0' : '1';
        $ai->general->backend = $want['ai'] === 'llm' ? 'local' : 'none';
        $ai->anomaly->enabled = $want['ai'] === 'off' ? '0' : '1';
        // the local language model runs on dedicated cores; the plugin has no default and refuses to start
        // without them: take the last cores (half of the CPU, at most 4) unless the operator chose some
        if ($want['ai'] === 'llm' && trim((string)$ai->local->cores) === '') {
            $ncpu = max(1, (int)trim((string)shell_exec('/sbin/sysctl -n hw.ncpu 2>/dev/null')));
            $n = max(1, min(4, intdiv($ncpu, 2)));
            $first = $ncpu - $n;
            $ai->local->cores = $n === 1 ? (string)$first : $first . '-' . ($ncpu - 1);
            $ai->local->threads = (string)$n;
            echo "ai_cores=" . (string)$ai->local->cores . "\n";
        }
        fe_save($ai, 'AI assistant');
    } elseif ($want['ai'] !== 'off') {
        echo "note=the AI assistant is not installed on this unit\n";
    }
    Config::getInstance()->save(null, false);
    foreach ($want as $k => $v) {
        echo "$k=$v\n";
    }
}

$cmd = $argv[1] ?? '';
if ($cmd === 'get') {
    fe_get();
} elseif ($cmd === 'set') {
    fe_set(array_slice($argv, 2));
} else {
    fe_fail('usage: features.php get | set ids=off|standard|full apps=0|1 av=0|1 ai=off|detect|llm');
}
