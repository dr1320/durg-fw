<?php

/*
 * DURG-FW kit .56: signature packs pushed by DURG-CMS (the fleet update channel for air-gapped units).
 *
 *   POST api/durgcms/sigpack/begin   {"size": bytes, "sha256": hex}       -> {"status":"ok","id":...}
 *   POST api/durgcms/sigpack/chunk   {"id":..., "index": n, "data": b64}   pieces of at most 8 MB, in order
 *   POST api/durgcms/sigpack/finish  {"id":...}                            size and SHA-256 of the whole pack
 *                                                                          checked, then sigload.sh installs it
 *                                                                          in the background (it can take minutes)
 *   GET  api/durgcms/sigpack/status[?id=...]                               what is installed (sigbundle.info) and,
 *                                                                          with an id, the result of that install
 *
 * The web GUI takes at most GUI_MAX_UPLOAD_MB per request, a pack is 100+ MB, hence the pieces.
 * sigpack-apply.sh (configd "durgcms sigpack apply", as root) runs sigload.sh, which checks every file of the pack against its SHA256SUMS,
 * refuses links, absolute or ".." paths and unlisted files, and reloads IDS and antivirus. Who sent the
 * pack is proven by the API key of the durg-cms user (certificate-pinned connection) and logged.
 * One upload at a time; an upload not finished within 2 hours is deleted. Privilege:
 * "DURG-CMS: Signature packs" (api-durgcms-sigpack), manage tier only.
 */

namespace OPNsense\DurgCms\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class SigpackController extends ApiControllerBase
{
    private const DIR = '/var/tmp/durg-sigpack';
    private const MAX_PACK = 1073741824;     /* 1 GB */
    private const MAX_CHUNK = 8388608;       /* 8 MB decoded */
    private const STALE = 7200;              /* 2 hours */

    private function fail($msg)
    {
        return ['status' => 'failed', 'message' => $msg];
    }

    private function log($msg)
    {
        syslog(LOG_NOTICE, 'durg-sigpack: ' . $msg . ' (api user ' . preg_replace('/[^ -~]/', '', (string)$this->getUserName()) .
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

    private function purge($keep = null)
    {
        foreach (glob(self::DIR . '/*', GLOB_ONLYDIR) ?: [] as $d) {
            if (basename($d) !== $keep && filemtime($d) < time() - self::STALE) {
                array_map('unlink', glob("$d/*") ?: []);
                @rmdir($d);
            }
        }
    }

    private function busy()
    {
        foreach (glob(self::DIR . '/*', GLOB_ONLYDIR) ?: [] as $d) {
            /* a finished install (rc written) keeps its result for status, but does not block the next upload */
            if (!is_file("$d/rc") && filemtime($d) >= time() - self::STALE) {
                return true;
            }
        }
        return false;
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
            return $this->fail('size must be 1 byte to 1 GB');
        }
        if (!preg_match('/^[0-9a-f]{64}$/', $sha)) {
            return $this->fail('sha256 must be 64 hex characters');
        }
        if (!is_dir(self::DIR) && !@mkdir(self::DIR, 0700, true)) {
            return $this->fail('cannot create ' . self::DIR);
        }
        @chmod(self::DIR, 0700);
        $this->purge();
        if ($this->busy()) {
            return $this->fail('another signature pack upload is in progress; try again later');
        }
        $free = @disk_free_space(self::DIR);
        if ($free !== false && $free < $size * 3) {
            return $this->fail('not enough free disk space for this pack');
        }
        $id = bin2hex(random_bytes(16));
        $d = self::DIR . '/' . $id;
        if (!@mkdir($d, 0700)) {
            return $this->fail('cannot create the upload directory');
        }
        file_put_contents("$d/meta.json", json_encode(['size' => $size, 'sha256' => $sha, 'next' => 0, 'have' => 0]));
        touch("$d/pack.tgz");
        chmod("$d/pack.tgz", 0600);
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
        if (file_put_contents("$d/pack.tgz", $data, FILE_APPEND | LOCK_EX) !== strlen($data)) {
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
        $clean = function () use ($d) {
            array_map('unlink', glob("$d/*") ?: []);
            @rmdir($d);
        };
        clearstatcache();
        if (filesize("$d/pack.tgz") !== (int)$m['size']) {
            $clean();
            $this->log("upload $id refused: incomplete");
            return $this->fail('the pack is incomplete (' . (int)$m['have'] . ' of ' . (int)$m['size'] . ' bytes)');
        }
        if (!hash_equals((string)$m['sha256'], hash_file('sha256', "$d/pack.tgz"))) {
            $clean();
            $this->log("upload $id refused: SHA-256 does not match");
            return $this->fail('the SHA-256 of the received pack does not match; nothing was installed');
        }
        /* sigpack-apply.sh runs sigload.sh on pack.tgz, writes result.txt and rc, deletes the pack */
        @unlink("$d/meta.json");
        file_put_contents("$d/state", 'installing');
        (new Backend())->configdpRun('durgcms sigpack apply', [$id], true);
        $this->log("upload $id complete, sha256 {$m['sha256']}; installing");
        return ['status' => 'ok', 'state' => 'installing', 'id' => $id, 'sha256' => $m['sha256']];
    }

    public function statusAction()
    {
        $r = ['status' => 'ok', 'installed' => []];
        $f = '/usr/local/share/durg/sigbundle.info';
        if (is_file($f)) {
            foreach (file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $l) {
                if (preg_match('/^([a-z0-9_]{1,48})=(.{0,400})$/', $l, $x) && !preg_match('/(token|key|secret|password)/', $x[1])) {
                    $r['installed'][$x[1]] = $x[2];
                }
            }
        }
        $id = (string)$this->request->get('id');
        if (preg_match('/^[0-9a-f]{32}$/', $id)) {
            $d = self::DIR . '/' . $id;
            if (!is_dir($d)) {
                $r['state'] = 'unknown';
            } elseif (is_file("$d/rc")) {
                $rc = (int)trim((string)file_get_contents("$d/rc"));
                $r['state'] = $rc === 0 ? 'installed' : 'failed';
                $r['output'] = mb_substr((string)@file_get_contents("$d/result.txt"), -8000);
            } else {
                $r['state'] = is_file("$d/state") ? 'installing' : 'uploading';
            }
        }
        $r['busy'] = is_dir(self::DIR) && $this->busy();
        return $r;
    }
}
