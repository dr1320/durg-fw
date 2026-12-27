<?php

/*
 * DURG-FW kit .56: offline firmware update packs pushed by DURG-CMS (durg-updatepack.sh).
 *
 *   POST api/durgcms/fwupdate/begin   {"size": bytes, "sha256": hex}               -> {"status":"ok","id":...}
 *   POST api/durgcms/fwupdate/chunk   {"id":..., "index": n, "data": b64}         pieces of at most 8 MB, in order
 *   POST api/durgcms/fwupdate/finish  {"id":..., "reboot": 0|1, "force": 0|1}    size and SHA-256 of the whole pack
 *                                                                                  checked, then fwupdate-apply.sh
 *                                                                                  stages it in the background
 *   GET  api/durgcms/fwupdate/status[?id=...]                                     installed release and, with an id,
 *                                                                                  the state of that update
 *
 * fwupdate-apply.sh (configd "durgcms fwupdate apply", as root) checks the pack (layout, optional pack signature,
 * SHA256SUMS, product, architecture, newer release) and stages it with durgfw-update -u -f -l, which verifies every
 * set signature against the repository fingerprints this unit trusts. One update at a time; an upload not finished
 * within 2 hours is deleted. Privilege "DURG-CMS: Firmware updates" (api-durgcms-fwupdate), manage tier only.
 */

namespace OPNsense\DurgCms\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class FwupdateController extends ApiControllerBase
{
    private const DIR = '/var/db/durg-fwupdate';
    private const MAX_PACK = 8589934592;     /* 8 GB */
    private const MAX_CHUNK = 8388608;       /* 8 MB decoded */
    private const STALE = 7200;              /* an unfinished upload: 2 hours */
    private const KEEP = 172800;             /* a finished update keeps its result 2 days */

    private function fail($msg)
    {
        return ['status' => 'failed', 'message' => $msg];
    }

    private function log($msg)
    {
        syslog(LOG_NOTICE, 'durg-fwupdate: ' . $msg . ' (api user ' . preg_replace('/[^ -~]/', '', (string)$this->getUserName()) .
            ' from ' . preg_replace('/[^0-9A-Fa-f.:]/', '', (string)($_SERVER['REMOTE_ADDR'] ?? '?')) . ')');
    }

    private function body()
    {
        $b = json_decode((string)$this->request->getRawBody(), true);
        return is_array($b) ? $b : [];
    }

    private function upload($id)
    {
        if (!is_string($id) || !preg_match('/^[0-9a-f]{32}$/', $id)) {
            return null;
        }
        $d = self::DIR . '/' . $id;
        return is_dir($d) && is_file("$d/meta.json") ? $d : null;
    }

    private function rmdir($d)
    {
        (new Backend())->configdpRun('durgcms fwupdate clean', [basename($d)], false, 120);
    }

    private function purge()
    {
        foreach (glob(self::DIR . '/*', GLOB_ONLYDIR) ?: [] as $d) {
            $age = time() - filemtime($d);
            if ((!is_file("$d/rc") && $age > self::STALE) || $age > self::KEEP) {
                $this->rmdir($d);
            }
        }
    }

    private function busy()
    {
        foreach (glob(self::DIR . '/*', GLOB_ONLYDIR) ?: [] as $d) {
            if (!is_file("$d/rc") && time() - filemtime($d) < self::STALE) {
                return true;
            }
        }
        return false;
    }

    private function installed()
    {
        $j = @json_decode((string)@file_get_contents('/usr/local/opnsense/version/core'), true);
        return [
            'core_release' => trim((string)shell_exec('/usr/local/sbin/pkg-static query %v durg-fw 2>/dev/null')),
            'product_version' => is_array($j) ? (string)($j['product_version'] ?? '') : '',
        ];
    }

    public function beginAction()
    {
        if (!$this->request->isPost()) {
            return $this->fail('POST required');
        }
        $b = $this->body();
        $size = (int)($b['size'] ?? 0);
        $sha = strtolower((string)($b['sha256'] ?? ''));
        if ($size < 1 || $size > self::MAX_PACK) {
            return $this->fail('size must be 1 byte to 8 GB');
        }
        if (!preg_match('/^[0-9a-f]{64}$/', $sha)) {
            return $this->fail('sha256 must be 64 hex characters');
        }
        if (!is_dir(self::DIR) && !@mkdir(self::DIR, 0700, true)) {
            return $this->fail('cannot create ' . self::DIR);
        }
        $this->purge();
        if ($this->busy()) {
            return $this->fail('another firmware update is being uploaded or installed; try again later');
        }
        $free = @disk_free_space(self::DIR);
        if ($free !== false && $free < $size * 3 + 1073741824) {
            return $this->fail(sprintf('not enough free disk space: %d MB free, about %d MB needed',
                intdiv((int)$free, 1048576), intdiv($size * 3, 1048576) + 1024));
        }
        $id = bin2hex(random_bytes(16));
        $d = self::DIR . '/' . $id;
        if (!@mkdir($d, 0700)) {
            return $this->fail('cannot create the upload directory');
        }
        file_put_contents("$d/meta.json", json_encode(['size' => $size, 'sha256' => $sha, 'next' => 0, 'have' => 0]));
        touch("$d/pack.tar");
        chmod("$d/pack.tar", 0600);
        $this->log("upload $id started, $size bytes, sha256 $sha");
        return ['status' => 'ok', 'id' => $id, 'chunk' => self::MAX_CHUNK];
    }

    public function chunkAction()
    {
        if (!$this->request->isPost()) {
            return $this->fail('POST required');
        }
        $b = $this->body();
        if (($d = $this->upload($b['id'] ?? null)) === null) {
            return $this->fail('unknown or expired upload id');
        }
        $m = json_decode((string)file_get_contents("$d/meta.json"), true);
        $index = (int)($b['index'] ?? -1);
        if ($index !== (int)$m['next']) {
            return $this->fail('expected piece ' . (int)$m['next'] . ', got ' . $index);
        }
        $data = base64_decode((string)($b['data'] ?? ''), true);
        if ($data === false || $data === '' || strlen($data) > self::MAX_CHUNK) {
            return $this->fail('a piece must be base64, 1 byte to 8 MB');
        }
        if ($m['have'] + strlen($data) > $m['size']) {
            return $this->fail('more data than announced');
        }
        if (file_put_contents("$d/pack.tar", $data, FILE_APPEND | LOCK_EX) !== strlen($data)) {
            return $this->fail('cannot write the piece (disk full?)');
        }
        $m['next']++;
        $m['have'] += strlen($data);
        file_put_contents("$d/meta.json", json_encode($m));
        touch($d);
        return ['status' => 'ok', 'have' => $m['have'], 'size' => $m['size']];
    }

    public function finishAction()
    {
        if (!$this->request->isPost()) {
            return $this->fail('POST required');
        }
        $b = $this->body();
        if (($d = $this->upload($b['id'] ?? null)) === null) {
            return $this->fail('unknown or expired upload id');
        }
        $m = json_decode((string)file_get_contents("$d/meta.json"), true);
        $id = basename($d);
        clearstatcache();
        if (filesize("$d/pack.tar") !== (int)$m['size']) {
            $this->rmdir($d);
            $this->log("update $id refused: incomplete");
            return $this->fail('the pack is incomplete (' . (int)$m['have'] . ' of ' . (int)$m['size'] . ' bytes)');
        }
        if (!hash_equals((string)$m['sha256'], hash_file('sha256', "$d/pack.tar"))) {
            $this->rmdir($d);
            $this->log("update $id refused: SHA-256 does not match");
            return $this->fail('the SHA-256 of the received pack does not match; nothing was installed');
        }
        $reboot = !empty($b['reboot']) ? '1' : '0';
        $force = !empty($b['force']) ? '1' : '0';
        @unlink("$d/meta.json");
        file_put_contents("$d/state", 'installing');
        (new Backend())->configdpRun('durgcms fwupdate apply', [$id, $reboot, $force], true);
        $this->log("update $id complete, sha256 {$m['sha256']}; staging" . ($reboot === '1' ? ', reboot when staged' : ''));
        return ['status' => 'ok', 'state' => 'installing', 'id' => $id];
    }

    public function statusAction()
    {
        $r = ['status' => 'ok', 'installed' => $this->installed()];
        $id = (string)$this->request->get('id');
        if (preg_match('/^[0-9a-f]{32}$/', $id)) {
            $d = self::DIR . '/' . $id;
            $target = is_file("$d/target") ? trim((string)file_get_contents("$d/target")) : '';
            $r['target'] = $target;
            if (!is_dir($d)) {
                $r['state'] = 'unknown';
            } elseif (is_file("$d/rc")) {
                $rc = (int)trim((string)file_get_contents("$d/rc"));
                if ($rc !== 0) {
                    $r['state'] = 'failed';
                } elseif ($target !== '' && $r['installed']['core_release'] === $target
                    && @filemtime('/var/run/dmesg.boot') > @filemtime("$d/rc")) {
                    // installed only after a boot that came after staging: on a reinstall ("force") the release
                    // matches before the reboot, so the release alone would report it too early (build 129 test)
                    $r['state'] = 'installed';
                } else {
                    $r['state'] = is_file("$d/state.after") ? 'rebooting' : 'staged';
                }
                $r['output'] = mb_substr((string)@file_get_contents("$d/result.txt"), -8000);
            } else {
                $r['state'] = is_file("$d/state") ? 'installing' : 'uploading';
            }
        }
        $r['busy'] = is_dir(self::DIR) && $this->busy();
        return $r;
    }
}
