<?php

/*
 * DURG-FW kit 144: tests of safeapply.php, cmsblock.php and the privilege update, without a firewall.
 *   php kit/tests/kit144.php        exit 0 = all passed
 * The configuration, configctl, cron and pfctl are stand-ins in a temporary directory; addresses are RFC 5737/3849.
 */

namespace OPNsense\Core {
    /* the part of the real class that safeapply.php uses */
    class Config
    {
        public static $file;
        public static $saves = [];
        private static $me = null;
        private $x;

        public static function getInstance()
        {
            return self::$me ?? (self::$me = new self());
        }

        public function lock()
        {
            $this->x = simplexml_load_file(self::$file);
            return $this;
        }

        public function unlock()
        {
            return $this;
        }

        public function object()
        {
            return $this->x;
        }

        public function save($revision = null)
        {
            self::$saves[] = $revision;
            file_put_contents(self::$file, $this->x->asXML());
        }
    }
}

namespace {
    $T = sys_get_temp_dir() . '/durg-kit144-' . getmypid();
    mkdir($T);
    register_shutdown_function(function () use ($T) {
        exec('rm -rf ' . escapeshellarg($T));
    });
    foreach (['configctl' => "echo \"\$*\" >> $T/calls; [ ! -f $T/configd-dead ] || exit 1; echo OK", 'filter' => "echo direct >> $T/calls",
        'cron' => "[ ! -f $T/no-cron ]", 'pfctl' => "echo \"\$*\" >> $T/pf
case \"\$*\" in
*durg_cms\\ -T\\ test*) [ \"\$5\" = 192.0.2.100 ] ;;
*replace*) cat > $T/table ;;
-sr) [ -f $T/no-rule ] || echo 'block drop in log quick inet from <durg_cms_deny> to any' ;;
esac"] as $n => $body) {
        file_put_contents("$T/$n", "#!/bin/sh\n$body\n");
        chmod("$T/$n", 0755);
    }
    define('DURG_SA_TEST', 1);
    define('DURG_SA_DIR', "$T/sa");
    define('DURG_SA_CONFIGCTL', "$T/configctl");
    define('DURG_SA_FILTER', "$T/filter");
    define('DURG_SA_CRON', "$T/cron");
    define('DURG_CB_TEST', 1);
    define('DURG_CB_DIR', "$T/cb");
    define('DURG_CB_PFCTL', "$T/pfctl");
    ob_start();                          /* the first line of the scripts (#!) */
    require __DIR__ . '/../durg-cms-gui/safeapply.php';
    require __DIR__ . '/../durg-cms-gui/cmsblock.php';
    ob_end_clean();

    $fail = 0;
    $n = 0;
    function ok($what, $cond, $info = null)
    {
        global $fail, $n;
        $n++;
        if (!$cond) {
            $fail++;
            echo "FAIL $what " . json_encode($info) . "\n";
        }
    }
    function sa(...$a)
    {
        return sa_main(array_merge(['x'], array_map('strval', $a)));
    }
    function cb(...$a)
    {
        return cb_main(array_merge(['x'], array_map('strval', $a)));
    }

    $xml = '<?xml version="1.0"?><opnsense><system><hostname>fw1</hostname></system><nat><rule uuid="n1"><target>198.51.100.10</target></rule></nat>'
        . '<OPNsense><Firewall><Alias version="1.0.1"><aliases><alias uuid="a1"><name>servers</name></alias></aliases></Alias>'
        . '<Filter version="1.0.7"><rules><rule uuid="r1"><action>pass</action></rule></rules></Filter></Firewall></OPNsense></opnsense>';
    $C = \OPNsense\Core\Config::$file = "$T/config.xml";
    $change = function () use ($C) {
        $x = simplexml_load_file($C);
        $x->OPNsense->Firewall->Filter->rules->rule->action = 'block';
        unset($x->OPNsense->Firewall->Alias->aliases->alias);
        $x->addChild('filter')->addChild('rule', 'new');
        $x->system->hostname = 'renamed';
        file_put_contents($C, $x->asXML());
    };
    $isOld = function () use ($C) {
        $x = simplexml_load_file($C);
        return (string)$x->OPNsense->Firewall->Filter->rules->rule->action === 'pass' && (string)$x->OPNsense->Firewall->Alias->aliases->alias->name === 'servers'
            && (string)$x->OPNsense->Firewall->Alias['version'] === '1.0.1' && !isset($x->filter) && (string)$x->nat->rule['uuid'] === 'n1';
    };
    $late = function ($s) {
        $p = json_decode(file_get_contents(DURG_SA_DIR . '/pending.json'), true);
        $p['deadline'] = time() + $s;
        file_put_contents(DURG_SA_DIR . '/pending.json', json_encode($p));
    };
    $calls = function () use ($T) {
        $c = (string)@file_get_contents("$T/calls");
        @unlink("$T/calls");
        return $c;
    };

    /* ---- safe apply */
    file_put_contents($C, $xml);
    foreach (['59', '901', '', '1;id', '-5'] as $bad) {
        ok("window '$bad' refused", sa('begin', $bad, 'x')['status'] === 'failed');
    }
    touch("$T/no-cron");
    ok('refused without cron', sa('begin', 120, 'x')['status'] === 'failed');
    unlink("$T/no-cron");
    $r = sa('begin', 120, "durg-cms@192.0.2.100\n");
    ok('begin', $r['status'] === 'ok' && strlen($r['id']) === 32 && $r['remaining'] > 100, $r);
    ok('saved file is private', (fileperms(DURG_SA_DIR . '/pending.json') & 0777) === 0600 && (fileperms(DURG_SA_DIR) & 0777) === 0700);
    ok('one at a time', sa('begin', 120, 'x')['status'] === 'failed');
    $change();
    ok('tick leaves a running window alone', sa('tick')['state'] === 'pending' && !$isOld());
    ok('another id does not confirm', sa('confirm', str_repeat('0', 32), 'x')['status'] === 'failed');
    ok('confirm', sa('confirm', $r['id'], 'x')['state'] === 'confirmed' && !$isOld() && $calls() === '');
    ok('confirmed only once', sa('confirm', $r['id'], 'x')['status'] === 'failed');
    ok('status of the finished change', sa('status', $r['id'])['state'] === 'confirmed');
    ok('nothing left for the tick', sa('tick')['state'] === 'none' && !$isOld());

    file_put_contents($C, $xml);
    $r = sa('begin', 60, 'x');
    $change();
    $late(-1);
    ok('tick takes back', sa('tick')['state'] === 'rolled_back' && $isOld());
    ok('the rest of the configuration stays', strpos(file_get_contents($C), '<hostname>renamed</hostname>') !== false);
    ok('the rules are loaded as Firewall: Aliases does', $calls() === "filter reload skip_alias\ntemplate reload OPNsense/Filter\nfilter refresh_aliases\n");
    ok('the revision says why', strpos(end(\OPNsense\Core\Config::$saves)['description'], 'not confirmed in time') !== false);
    $s = sa('status', $r['id']);
    ok('the result is kept without the configuration', $s['state'] === 'rolled_back' && strpos(file_get_contents(DURG_SA_DIR . "/result-{$r['id']}.json"), 'servers') === false, $s);

    $r = sa('begin', 60, 'x');
    $change();
    $late(-1);
    ok('a late confirmation takes back', sa('confirm', $r['id'], 'x')['status'] === 'failed' && $isOld());
    $r = sa('begin', 60, 'x');
    $change();
    ok('cancel takes back now', sa('cancel', $r['id'], 'x')['state'] === 'rolled_back' && $isOld());
    $calls();
    $r = sa('begin', 900, 'x');
    $change();
    ok('a restart takes back, without a reload', sa('boot')['state'] === 'rolled_back' && $isOld() && $calls() === '');
    $r = sa('begin', 900, 'x');
    $change();
    $late(999999);
    $p = json_decode(file_get_contents(DURG_SA_DIR . '/pending.json'), true);
    $p['started'] = time() + 5000;
    file_put_contents(DURG_SA_DIR . '/pending.json', json_encode($p));
    ok('a clock set back does not extend the window', sa('tick')['state'] === 'rolled_back');
    $r = sa('begin', 60, 'x');
    $change();
    $late(-1);
    touch("$T/configd-dead");
    $calls();
    ok('without configd the rules are loaded directly', sa('tick')['state'] === 'rolled_back' && strpos($calls(), 'direct') !== false && $isOld());
    unlink("$T/configd-dead");
    file_put_contents(DURG_SA_DIR . '/pending.json', '{"id":');
    ok('a damaged record is set aside', sa('tick')['state'] === 'none' && !is_file(DURG_SA_DIR . '/pending.json') && $isOld());
    $k = count(\OPNsense\Core\Config::$saves);
    $r = sa('begin', 60, 'x');
    ok('nothing changed: nothing written', sa('cancel', $r['id'], 'x')['state'] === 'rolled_back' && count(\OPNsense\Core\Config::$saves) === $k);

    /* ---- blocks */
    $table = function () use ($T) {
        return array_values(array_filter(explode("\n", (string)@file_get_contents("$T/table"))));
    };
    foreach (['', 'host.example', '203.0.113.0/24', '127.0.0.1', '0.0.0.0', '224.0.0.5', '255.255.255.255', '169.254.1.1', '::1', 'fe80::1', 'ff02::1', '203.0.113.5;id'] as $bad) {
        ok("block '$bad' refused", cb('add', $bad, 3600, 'x')['status'] === 'failed');
    }
    ok('DURG-CMS is not blocked', strpos(cb('add', '192.0.2.100', 3600, 'x')['message'], 'DURG-CMS') !== false);
    foreach (['59', '2592001', 'x', ''] as $bad) {
        ok("block for '$bad' refused", cb('add', '203.0.113.5', $bad, 'x')['status'] === 'failed');
    }
    touch("$T/no-rule");
    ok('refused without the rule', cb('add', '203.0.113.5', 3600, 'x')['status'] === 'failed' && $table() === []);
    unlink("$T/no-rule");
    ok('block', cb('add', '203.0.113.5', 3600, 'x')['status'] === 'ok' && $table() === ['203.0.113.5']);
    ok('open connections end', strpos(file_get_contents("$T/pf"), '-k 203.0.113.5') !== false);
    ok('IPv6, one spelling', cb('add', '2001:DB9:0:0::5', 3600, 'x')['address'] === '2001:db9::5' && count($table()) === 2);
    $first = cb('list')['blocks'][0]['expires'];
    cb('add', '203.0.113.5', 7200, 'x');
    ok('a second block changes the end', count(cb('list')['blocks']) === 2 && cb('list')['blocks'][0]['expires'] > $first);
    ok('remove', cb('remove', '2001:db9::5', 'x')['removed'] === true && $table() === ['203.0.113.5']);
    ok('remove twice is no error', cb('remove', '2001:db9::5', 'x') === ['status' => 'ok', 'address' => '2001:db9::5', 'removed' => false]);
    unlink("$T/table");
    ok('the tick fills the table after a restart', cb('tick')['status'] === 'ok' && $table() === ['203.0.113.5']);
    $b = json_decode(file_get_contents(DURG_CB_DIR . '/blocks.json'), true);
    $b['203.0.113.5']['expires'] = time() - 1;
    file_put_contents(DURG_CB_DIR . '/blocks.json', json_encode($b));
    ok('an expired block ends', cb('tick')['blocks'] === [] && $table() === [] && file_get_contents(DURG_CB_DIR . '/blocks.json') === '{}');

    /* ---- privileges after an update: durg-cms-enroll --sync-privileges */
    mkdir("$T/etc");
    file_put_contents("$T/etc/cms.conf", "CMS_GROUP_TIER=manage\nCMS_API_USER=durg-cms\n");
    foreach (['manage' => "a-one\na-two\n", 'monitor' => "a-one\n"] as $t => $l) {
        file_put_contents("$T/etc/cms-privileges-$t.txt", $l);
        file_put_contents("$T/etc/cms-privileges-$t.sha256", hash('sha256', $l) . "\n");
    }
    file_put_contents("$T/php", "#!/bin/sh\nshift; echo \"\$*\" >> $T/helper; echo group_changed=1; echo privileges=2\n");
    chmod("$T/php", 0755);
    $sync = function (...$more) use ($T) {
        @unlink("$T/helper");
        exec("DURG_ETC=$T/etc DURG_CMS_PHP=$T/php DURG_CMS_HELPER=h DURG_CMS_STATE=$T/e.state DURG_LOGGER=true DURG_CMS_ALLOW_NONROOT=1 sh "
            . escapeshellarg(__DIR__ . '/../durg-cms-enroll.sh') . ' --sync-privileges ' . implode(' ', $more) . ' 2>&1', $o, $rc);
        return [$rc, trim((string)@file_get_contents("$T/helper")), implode(' ', $o)];
    };
    ok('not enrolled: nothing', $sync() === [0, '', '']);
    file_put_contents("$T/e.state", "enrolled=REVOKED 2026-01-01\ntier=manage\n");
    ok('revoked: nothing', $sync() === [0, '', '']);
    file_put_contents("$T/e.state", "enrolled=2026-01-01T00:00:00Z\n");
    ok('unknown tier: nothing', $sync()[1] === '');
    file_put_contents("$T/e.state", "enrolled=2026-01-01T00:00:00Z\ntier=monitor\n");
    $r = $sync();
    ok('the monitor tier stays the monitor tier', $r[0] === 0 && strpos($r[1], 'cms-privileges-monitor.txt durg-cms') !== false, $r);
    ok('the same list is applied once', $sync()[1] === '');
    ok('no other tier', $sync('--tier', 'manage')[0] !== 0);
    file_put_contents("$T/etc/cms-privileges-monitor.txt", "page-other\n");
    ok('a changed list file is refused', $sync()[0] !== 0 && $sync()[1] === '');
    $l = "a-one\na-new\n";
    file_put_contents("$T/etc/cms-privileges-monitor.txt", $l);
    file_put_contents("$T/etc/cms-privileges-monitor.sha256", hash('sha256', $l) . "\n");
    ok('a new list is applied', strpos($sync()[1], 'group-ensure') !== false);

    echo $fail ? "$fail of $n checks failed\n" : "kit 144: $n checks passed\n";
    exit($fail ? 1 : 0);
}
