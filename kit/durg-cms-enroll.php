<?php
/*
 * durg-cms-enroll.php - configuration half of durg-cms-enroll (DURG-FW kit 2026-11-16.46).
 *
 * Installed as /usr/local/opnsense/scripts/durg/cms-enroll.php and called only by
 * /usr/local/sbin/durg-cms-enroll. It changes users, groups, API keys, the host
 * name and the management WireGuard instance through the same model classes the
 * web GUI uses (OPNsense\Auth\User, OPNsense\Auth\Group, OPNsense\Wireguard\*), so
 * validation, password hashing, the API key format and the configuration
 * history are the ones upstream OPNsense 26.7.4 has.
 *
 * Output is "key=value" lines on stdout. Secrets are printed only by key-add.
 * Exit status: 0 ok, 1 refused or failed (message on stderr).
 */

if (!defined('DURG_CMS_TEST')) {
    require_once('script/load_phalcon.php');
}

use OPNsense\Auth\Group;
use OPNsense\Auth\User;
use OPNsense\Core\Config;

function ce_fail($msg)
{
    fwrite(STDERR, 'durg-cms-enroll: ' . $msg . "\n");
    return 1;
}

function ce_out($k, $v)
{
    echo $k . '=' . $v . "\n";
}

/* YYYY-MM-DD -> MM/DD/YYYY (the format of the account expiry field), null when not a real date */
function ce_expiry_mdy($ymd)
{
    if (!preg_match('/^([0-9]{4})-([0-9]{2})-([0-9]{2})$/', (string)$ymd, $m) || !checkdate((int)$m[2], (int)$m[3], (int)$m[1])) {
        return null;
    }
    return $m[2] . '/' . $m[3] . '/' . $m[1];
}

function ce_privs_from_file($file)
{
    $privs = [];
    foreach (@file($file, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        $line = trim($line);
        if ($line === '' || $line[0] === '#') {
            continue;
        }
        if (!preg_match('/^[a-z0-9-]+$/', $line)) {
            return null;
        }
        $privs[$line] = true;
    }
    $privs = array_keys($privs);
    sort($privs);
    return $privs;
}

function ce_find_group($gmdl, $name)
{
    foreach ($gmdl->group->iterateItems() as $uuid => $g) {
        if ((string)$g->name === $name) {
            return $g;
        }
    }
    return null;
}

function ce_find_user($umdl, $name)
{
    foreach ($umdl->user->iterateItems() as $uuid => $u) {
        if ((string)$u->name === $name) {
            return $u;
        }
    }
    return null;
}

function ce_validate_and_save($mdl, $label)
{
    $parts = [];
    foreach ($mdl->performValidation() as $m) {
        $parts[] = $m->getField() . ': ' . $m->getMessage();
    }
    if (!empty($parts)) {
        Config::getInstance()->unlock();
        return $label . ' rejected: ' . implode('; ', $parts);
    }
    $mdl->serializeToConfig(false, true);
    Config::getInstance()->save(null, false);
    return null;
}

/* group-ensure <privilege-file> <group-name>: the group exists and holds exactly the listed privileges, never page-all */
function ce_group_ensure($argv)
{
    $file = $argv[0] ?? '';
    $name = $argv[1] ?? '';
    $privs = ce_privs_from_file($file);
    if ($privs === null || empty($privs) || in_array('page-all', $privs, true)) {
        return ce_fail('the privilege list ' . $file . ' is missing, malformed, empty or contains page-all');
    }
    Config::getInstance()->lock();
    $gmdl = new Group();
    $g = ce_find_group($gmdl, $name);
    $created = 0;
    if ($g === null) {
        $g = $gmdl->group->add();
        $g->name = $name;
        $g->scope = 'user';
        $g->description = 'DURG-CMS management (API only, no members except the durg-cms user)';
        $created = 1;
    }
    $before = (string)$g->priv;
    $g->priv = implode(',', $privs);
    $changed = $created || ($before !== (string)$g->priv);
    if ($changed) {
        $err = ce_validate_and_save($gmdl, 'group');
        if ($err !== null) {
            return ce_fail($err);
        }
    } else {
        Config::getInstance()->unlock();
    }
    ce_out('group', $name);
    ce_out('group_created', (string)$created);
    ce_out('group_changed', $changed ? '1' : '0');
    ce_out('gid', (string)$g->gid);
    ce_out('privileges', (string)count($privs));
    return 0;
}

/* user-ensure <name> <YYYY-MM-DD> <group>: a no-shell, random-password user whose only group is <group> */
function ce_user_ensure($argv)
{
    $name = $argv[0] ?? '';
    $mdy = ce_expiry_mdy($argv[1] ?? '');
    $gname = $argv[2] ?? '';
    if ($mdy === null || !preg_match('/^[a-zA-Z0-9._-]{1,32}$/', $name)) {
        return ce_fail('user-ensure: bad user name or expiry date');
    }
    Config::getInstance()->lock();
    $umdl = new User();
    $gmdl = new Group();
    $g = ce_find_group($gmdl, $gname);
    if ($g === null) {
        Config::getInstance()->unlock();
        return ce_fail('group ' . $gname . ' does not exist (run group-ensure first)');
    }
    $u = ce_find_user($umdl, $name);
    $created = 0;
    if ($u === null) {
        $u = $umdl->user->add();
        $u->name = $name;
        $u->descr = 'DURG-CMS API user';
        $u->scope = 'user';
        $created = 1;
    }
    if ($created || (string)$u->password === '') {
        /* random password, never shown, the same way the "scrambled password" option works */
        $pw = bin2hex(random_bytes(32));
        $hash = $umdl->generatePasswordHash($pw);
        if ($hash === false || strpos($hash, '$') !== 0) {
            Config::getInstance()->unlock();
            return ce_fail('could not hash the random password');
        }
        $u->password = $hash;
        $u->pwd_changed_at = (string)microtime(true);
    }
    $u->disabled = '0';
    $u->shell = '';
    $u->expires = $mdy;
    $u->priv = '';
    $u->group_memberships = (string)$g->gid;
    /* membership lives on the group side as well: durg-cms is in this group and in no other */
    foreach ($gmdl->group->iterateItems() as $uuid => $grp) {
        $members = array_filter(explode(',', (string)$grp->member), 'strlen');
        $uid = (string)$u->uid;
        $has = in_array($uid, $members, true);
        $want = ((string)$grp->name === $gname);
        if ($want && !$has) {
            $members[] = $uid;
        } elseif (!$want && $has) {
            $members = array_values(array_diff($members, [$uid]));
        } else {
            continue;
        }
        $grp->member = implode(',', $members);
    }
    $err = ce_validate_and_save($umdl, 'user');
    if ($err !== null) {
        return ce_fail($err);
    }
    $gmdl->serializeToConfig(false, true);
    Config::getInstance()->save(null, false);
    ce_out('user', $name);
    ce_out('user_created', (string)$created);
    ce_out('uid', (string)$u->uid);
    ce_out('expires', $argv[1]);
    ce_out('api_keys', (string)count($u->apikeys->all()));
    return 0;
}

/* key-add <user>: the same call as the GUI key button (api/auth/user/addApiKey); prints key and secret ONCE */
function ce_key_add($argv)
{
    $name = $argv[0] ?? '';
    Config::getInstance()->lock();
    $umdl = new User();
    $u = ce_find_user($umdl, $name);
    if ($u === null) {
        Config::getInstance()->unlock();
        return ce_fail('user ' . $name . ' does not exist');
    }
    $tmp = $u->apikeys->add();
    if (empty($tmp)) {
        Config::getInstance()->unlock();
        return ce_fail('the API key could not be created');
    }
    $umdl->serializeToConfig(false, true);
    Config::getInstance()->save(null, false);
    ce_out('key', $tmp['key']);
    ce_out('secret', $tmp['secret']);
    return 0;
}

/* key-list <user>: one existing key per line (no secrets) */
function ce_key_list($argv)
{
    $umdl = new User();
    $u = ce_find_user($umdl, $argv[0] ?? '');
    if ($u === null) {
        ce_out('user_exists', '0');
        return 0;
    }
    ce_out('user_exists', '1');
    foreach ($u->apikeys->all() as $k) {
        ce_out('existing_key', $k['key']);
    }
    return 0;
}

/* key-del <user> <key|ALL> */
function ce_key_del($argv)
{
    $name = $argv[0] ?? '';
    $which = $argv[1] ?? '';
    Config::getInstance()->lock();
    $umdl = new User();
    $u = ce_find_user($umdl, $name);
    if ($u === null) {
        Config::getInstance()->unlock();
        ce_out('deleted', '0');
        return 0;
    }
    $n = 0;
    foreach ($u->apikeys->all() as $k) {
        if ($which === 'ALL' || $which === $k['key']) {
            if ($u->apikeys->del($k['key'])) {
                $n++;
            }
        }
    }
    if ($n > 0) {
        $umdl->serializeToConfig(false, true);
        Config::getInstance()->save(null, false);
    } else {
        Config::getInstance()->unlock();
    }
    ce_out('deleted', (string)$n);
    return 0;
}

/* user-disable <user> */
function ce_user_disable($argv)
{
    Config::getInstance()->lock();
    $umdl = new User();
    $u = ce_find_user($umdl, $argv[0] ?? '');
    if ($u === null) {
        Config::getInstance()->unlock();
        ce_out('user_exists', '0');
        return 0;
    }
    $u->disabled = '1';
    $err = ce_validate_and_save($umdl, 'user');
    if ($err !== null) {
        return ce_fail($err);
    }
    ce_out('user_exists', '1');
    ce_out('disabled', '1');
    return 0;
}

/* status <user> <group> <privilege-file> */
function ce_status($argv)
{
    $uname = $argv[0] ?? '';
    $gname = $argv[1] ?? '';
    $want = ce_privs_from_file($argv[2] ?? '');
    $gmdl = new Group();
    $umdl = new User();
    $g = ce_find_group($gmdl, $gname);
    ce_out('group_exists', $g === null ? '0' : '1');
    if ($g !== null) {
        $have = array_filter(explode(',', (string)$g->priv), 'strlen');
        sort($have);
        ce_out('group_privileges', (string)count($have));
        ce_out('group_matches_list', ($want !== null && $have === $want) ? '1' : '0');
        ce_out('group_has_page_all', in_array('page-all', $have, true) ? '1' : '0');
        ce_out('group_extra', implode(',', array_diff($have, $want ?? [])));
        ce_out('group_missing', implode(',', array_diff($want ?? [], $have)));
    }
    $u = ce_find_user($umdl, $uname);
    ce_out('user_exists', $u === null ? '0' : '1');
    if ($u !== null) {
        ce_out('disabled', (string)$u->disabled === '1' ? '1' : '0');
        ce_out('expires_mdy', (string)$u->expires);
        ce_out('shell', (string)$u->shell);
        ce_out('groups', (string)$u->group_memberships);
        ce_out('direct_privileges', (string)$u->priv);
        ce_out('api_keys', (string)count($u->apikeys->all()));
    }
    return 0;
}

/* hostname-set <label> */
function ce_hostname_set($argv)
{
    $h = $argv[0] ?? '';
    if (!preg_match('/^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/', $h)) {
        return ce_fail('not a valid host name label: ' . $h);
    }
    $cfg = Config::getInstance();
    $cfg->lock();
    $obj = $cfg->object();
    $obj->system->hostname = $h;
    $cfg->save(null, false);
    ce_out('hostname', $h);
    return 0;
}

/*
 * wg-setup <name> <tunnel-ip/prefix> <hub-pubkey> <hub-endpoint host:port> <allowed-ips> <private-key> <public-key>
 *
 * Creates (or updates) one WireGuard instance "<name>" with the unit's own key pair and one peer, the HQ
 * hub, and switches the WireGuard service on. The key pair is made by the caller (the unit itself);
 * nothing of it is ever part of the image. The instance stays under its own name so a second run updates it.
 */
function ce_wg_setup($argv)
{
    [$name, $addr, $hubkey, $hubep, $allowed, $priv, $pub] = array_pad($argv, 7, '');
    if (!class_exists('OPNsense\\Wireguard\\Server') || !class_exists('OPNsense\\Wireguard\\Client') || !class_exists('OPNsense\\Wireguard\\General')) {
        return ce_fail('the WireGuard models are not available on this system');
    }
    if (!preg_match('/^(.+):([0-9]{1,5})$/', $hubep, $m)) {
        return ce_fail('hub endpoint must be host:port');
    }
    [$ehost, $eport] = [$m[1], $m[2]];
    Config::getInstance()->lock();
    $smdl = new \OPNsense\Wireguard\Server();
    $cmdl = new \OPNsense\Wireguard\Client();
    $gmdl = new \OPNsense\Wireguard\General();

    $peer = null;
    foreach ($cmdl->clients->client->iterateItems() as $uuid => $c) {
        if ((string)$c->name === $name . '-hub') {
            $peer = [$uuid, $c];
        }
    }
    if ($peer === null) {
        $c = $cmdl->clients->client->add();
        $puuid = (string)$c->getAttributes()['uuid'];
    } else {
        [$puuid, $c] = $peer;
    }
    $c->name = $name . '-hub';
    $c->enabled = '1';
    $c->pubkey = $hubkey;
    $c->serveraddress = $ehost;
    $c->serverport = $eport;
    $c->tunneladdress = $allowed;
    $c->keepalive = '25';

    $srv = null;
    foreach ($smdl->servers->server->iterateItems() as $uuid => $s) {
        if ((string)$s->name === $name) {
            $srv = $s;
        }
    }
    if ($srv === null) {
        $srv = $smdl->servers->server->add();
    }
    $srv->name = $name;
    $srv->enabled = '1';
    $srv->privkey = $priv;
    $srv->pubkey = $pub;
    $srv->tunneladdress = $addr;
    $srv->peers = $puuid;
    $gmdl->enabled = '1';

    foreach ([[$cmdl, 'WireGuard peer'], [$smdl, 'WireGuard instance'], [$gmdl, 'WireGuard general']] as [$mdl, $label]) {
        $parts = [];
        foreach ($mdl->performValidation() as $msg) {
            $parts[] = $msg->getField() . ': ' . $msg->getMessage();
        }
        if (!empty($parts)) {
            Config::getInstance()->unlock();
            return ce_fail($label . ' rejected: ' . implode('; ', $parts));
        }
    }
    $cmdl->serializeToConfig(false, true);
    $smdl->serializeToConfig(false, true);
    $gmdl->serializeToConfig(false, true);
    Config::getInstance()->save(null, false);
    ce_out('wg_instance', $name);
    ce_out('wg_instance_number', (string)$srv->instance);
    ce_out('wg_peer', $name . '-hub');
    return 0;
}

/* the configured interfaces (wan, lan, optN) */
function ce_interfaces()
{
    $cfg = Config::getInstance()->object();
    $out = [];
    if (isset($cfg->interfaces)) {
        foreach ($cfg->interfaces->children() as $key => $node) {
            $out[(string)$key] = !empty((string)$node->descr) ? (string)$node->descr : strtoupper((string)$key);
        }
    }
    return $out;
}

/* interfaces: one "if=<key>|<description>" line per interface (for the GUI page) */
function ce_list_interfaces($argv)
{
    foreach (ce_interfaces() as $k => $d) {
        ce_out('if', $k . '|' . preg_replace('/[^ -~]/', '', $d));
    }
    return 0;
}

/* gui-port: the web GUI port (443 when unset) */
function ce_gui_port($argv)
{
    $cfg = Config::getInstance()->object();
    $port = (string)($cfg->system->webgui->port ?? '');
    $proto = (string)($cfg->system->webgui->protocol ?? 'https');
    ce_out('port', $port !== '' ? $port : ($proto === 'https' ? '443' : '80'));
    return 0;
}

function ce_find_alias($amdl, $name)
{
    foreach ($amdl->aliases->alias->iterateItems() as $uuid => $a) {
        if ((string)$a->name === $name) {
            return [$uuid, $a];
        }
    }
    return [null, null];
}

/* one DURG-CMS source: address, network or host name; returns 'net', 'host' or null */
function ce_source_kind($s)
{
    if (filter_var($s, FILTER_VALIDATE_IP)) {
        return 'net';
    }
    if (strpos($s, '/') !== false) {
        [$ip, $len] = explode('/', $s, 2);
        if (ctype_digit($len) && filter_var($ip, FILTER_VALIDATE_IP)) {
            $v6 = strpos($ip, ':') !== false;
            return ((int)$len >= ($v6 ? 16 : 8) && (int)$len <= ($v6 ? 128 : 32)) ? 'net' : null;
        }
        return null;
    }
    if (strlen($s) <= 253 && preg_match('/[A-Za-z]/', $s) &&
        preg_match('/^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$/', $s)) {
        return 'host';
    }
    return null;
}

/*
 * access-set <sources> <interfaces> <ports>
 *   sources    comma list of addresses, networks and host names ("" = no DURG-CMS access)
 *   interfaces comma list of interface keys (wan, opt2, wireguard)
 *   ports      gui | gui+ssh
 * Writes the firewall alias durg_cms (type network: addresses, networks and, when there are host
 * names, the nested host alias durg_cms_hosts) and system/durg/cms, which filter.lib.inc turns
 * into the DURG-CMS access rule. Both aliases belong to this tool: a manual edit is overwritten.
 */
function ce_access_set($argv)
{
    [$srcs, $ifs, $ports] = array_pad($argv, 3, '');
    $nets = [];
    $hosts = [];
    foreach (array_filter(array_map('trim', explode(',', $srcs)), 'strlen') as $s) {
        $k = ce_source_kind($s);
        if ($k === null) {
            return ce_fail('not an address, network or host name: ' . $s);
        }
        if ($k === 'host') {
            $hosts[$s] = $s;
        } else {
            $nets[$s] = $s;
        }
    }
    if (!in_array($ports, ['gui', 'gui+ssh'], true)) {
        return ce_fail('ports must be gui or gui+ssh');
    }
    $known = ce_interfaces();
    $iflist = [];
    foreach (array_filter(array_map('trim', explode(',', $ifs)), 'strlen') as $i) {
        if ($i !== 'wireguard' && !isset($known[$i])) {
            return ce_fail('no interface ' . $i . ' on this unit (' . implode(', ', array_keys($known)) . ')');
        }
        $iflist[$i] = $i;
    }
    $on = !empty($nets) || !empty($hosts);
    if ($on && empty($iflist)) {
        return ce_fail('choose at least one interface for the DURG-CMS access rule');
    }

    /* step 1: durg_cms (the alias the rule uses); first without the nested host alias, so it validates */
    Config::getInstance()->lock();
    $amdl = new \OPNsense\Firewall\Alias();
    \OPNsense\Firewall\Util::attachAliasObject($amdl); /* Util caches one alias object per process; without this, durg_cms_hosts saved in step 2 is "not a network" (26.7) */
    [$nuuid, $na] = ce_find_alias($amdl, 'durg_cms');
    if (!$on) {
        if ($nuuid !== null) {
            $amdl->aliases->alias->del($nuuid);
        }
    } else {
        if ($na === null) {
            $na = $amdl->aliases->alias->add();
        }
        $na->enabled = '1';
        $na->name = 'durg_cms';
        $na->type = 'network';
        $na->content = implode("\n", array_values($nets));
        $na->description = 'DURG-CMS management sources (set by System: DURG-CMS / durg-cms-enroll)';
    }
    $err = ce_validate_and_save($amdl, 'alias durg_cms');
    if ($err !== null) {
        return ce_fail($err);
    }
    /* step 2: the host-name alias, created or removed */
    Config::getInstance()->lock();
    $amdl = new \OPNsense\Firewall\Alias();
    \OPNsense\Firewall\Util::attachAliasObject($amdl); /* Util caches one alias object per process; without this, durg_cms_hosts saved in step 2 is "not a network" (26.7) */
    [$huuid, $ha] = ce_find_alias($amdl, 'durg_cms_hosts');
    if (!empty($hosts)) {
        if ($ha === null) {
            $ha = $amdl->aliases->alias->add();
        }
        $ha->enabled = '1';
        $ha->name = 'durg_cms_hosts';
        $ha->type = 'host';
        $ha->content = implode("\n", array_values($hosts));
        $ha->description = 'DURG-CMS host names (set by System: DURG-CMS / durg-cms-enroll)';
    } elseif ($huuid !== null) {
        $amdl->aliases->alias->del($huuid);
    }
    $err = ce_validate_and_save($amdl, 'alias durg_cms_hosts');
    if ($err !== null) {
        return ce_fail($err);
    }
    /* step 3: nest the host-name alias into durg_cms */
    if (!empty($hosts)) {
        Config::getInstance()->lock();
        $amdl = new \OPNsense\Firewall\Alias();
        \OPNsense\Firewall\Util::attachAliasObject($amdl); /* Util caches one alias object per process; without this, durg_cms_hosts saved in step 2 is "not a network" (26.7) */
        [$nuuid, $na] = ce_find_alias($amdl, 'durg_cms');
        $content = array_values($nets);
        $content[] = 'durg_cms_hosts';
        $na->content = implode("\n", $content);
        $err = ce_validate_and_save($amdl, 'alias durg_cms');
        if ($err !== null) {
            return ce_fail($err);
        }
    }
    \OPNsense\Firewall\Util::attachAliasObject(null);
    $cfg = Config::getInstance();
    $cfg->lock();
    $obj = $cfg->object();
    if (!isset($obj->system->durg)) {
        $obj->system->addChild('durg');
    }
    unset($obj->system->durg->cms);
    if ($on) {
        $c = $obj->system->durg->addChild('cms');
        $c->addChild('enabled', '1');
        $c->addChild('interfaces', implode(',', array_keys($iflist)));
        $c->addChild('ports', $ports);
    }
    $cfg->save(null, false);
    ce_out('alias', $on ? 'durg_cms' : '');
    ce_out('interfaces', implode(',', array_keys($iflist)));
    ce_out('ports', $ports);
    return 0;
}

/* access-clear: removes the aliases and the access rule settings */
function ce_access_clear($argv)
{
    return ce_access_set(['', '', 'gui+ssh']);
}

/* wg-disable <name>: switches the management WireGuard instance and its hub peer off (kept for the record) */
function ce_wg_disable($argv)
{
    $name = $argv[0] ?? '';
    if (!class_exists('OPNsense\\Wireguard\\Server') || !class_exists('OPNsense\\Wireguard\\Client')) {
        ce_out('wg_disabled', '0');
        return 0;
    }
    Config::getInstance()->lock();
    $smdl = new \OPNsense\Wireguard\Server();
    $cmdl = new \OPNsense\Wireguard\Client();
    $n = 0;
    foreach ($smdl->servers->server->iterateItems() as $uuid => $s) {
        if ((string)$s->name === $name && (string)$s->enabled === '1') {
            $s->enabled = '0';
            $n++;
        }
    }
    foreach ($cmdl->clients->client->iterateItems() as $uuid => $c) {
        if ((string)$c->name === $name . '-hub' && (string)$c->enabled === '1') {
            $c->enabled = '0';
            $n++;
        }
    }
    if ($n === 0) {
        Config::getInstance()->unlock();
        ce_out('wg_disabled', '0');
        return 0;
    }
    $cmdl->serializeToConfig(false, true);
    $smdl->serializeToConfig(false, true);
    Config::getInstance()->save(null, false);
    ce_out('wg_disabled', '1');
    return 0;
}

/*
 * gui-cert-install <cert.pem> <key.pem> <address> (kit .49): add a certificate to the trust store
 * and make it the web GUI certificate, as webgui_create_selfsigned() does at first boot. The previous
 * certificate stays in the store. The caller restarts the web GUI. (Not the legacy config.inc/
 * write_config(): included inside a function its \$config is local, and an empty one was saved.)
 */
function ce_gui_cert_install($argv)
{
    $crt = @file_get_contents($argv[0] ?? '');
    $key = @file_get_contents($argv[1] ?? '');
    $addr = $argv[2] ?? '';
    if (empty($crt) || empty($key) || strpos($crt, 'BEGIN CERTIFICATE') === false || strpos($key, 'PRIVATE KEY') === false) {
        return ce_fail('gui-cert-install needs a PEM certificate file and a PEM key file');
    }
    if (!filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return ce_fail('gui-cert-install needs the IPv4 management address');
    }
    $x = openssl_x509_parse($crt);
    if ($x === false || openssl_x509_check_private_key($crt, $key) !== true) {
        return ce_fail('gui-cert-install: the certificate and the key do not belong together');
    }
    /* the same entry webgui_create_selfsigned() writes (cert_import() of a self-signed certificate:
     * refid, descr, crt, prv; no caref), through the configuration object every other command uses */
    $cfg = Config::getInstance();
    $cfg->lock();
    $obj = $cfg->object();
    if (!isset($obj->system->webgui) || !isset($obj->interfaces) || count($obj->interfaces->children()) == 0) {
        $cfg->unlock();
        return ce_fail('gui-cert-install: the configuration read has no interfaces or web GUI section - nothing was changed');
    }
    $refid = uniqid();
    $node = $obj->addChild('cert');
    $node->addChild('refid', $refid);
    $node->addChild('descr', 'Web GUI TLS certificate (' . $addr . ', DURG-CMS enrollment)');
    $node->addChild('crt', base64_encode($crt));
    $node->addChild('prv', base64_encode($key));
    $obj->system->webgui->{'ssl-certref'} = $refid;
    $cfg->save(null, false);
    ce_out('certref', $refid);
    return 0;
}

function durg_cms_enroll_main($argv)
{
    $cmd = $argv[1] ?? '';
    $args = array_slice($argv, 2);
    switch ($cmd) {
        case 'group-ensure':
            return ce_group_ensure($args);
        case 'user-ensure':
            return ce_user_ensure($args);
        case 'key-add':
            return ce_key_add($args);
        case 'key-list':
            return ce_key_list($args);
        case 'key-del':
            return ce_key_del($args);
        case 'user-disable':
            return ce_user_disable($args);
        case 'status':
            return ce_status($args);
        case 'hostname-set':
            return ce_hostname_set($args);
        case 'wg-setup':
            return ce_wg_setup($args);
        case 'wg-disable':
            return ce_wg_disable($args);
        case 'access-set':
            return ce_access_set($args);
        case 'access-clear':
            return ce_access_clear($args);
        case 'interfaces':
            return ce_list_interfaces($args);
        case 'gui-port':
            return ce_gui_port($args);
        case 'gui-cert-install':
            return ce_gui_cert_install($args);
        default:
            fwrite(STDERR, "durg-cms-enroll.php: unknown command '" . $cmd . "'\n");
            return 1;
    }
}

if (!defined('DURG_CMS_TEST')) {
    exit(durg_cms_enroll_main($argv));
}
