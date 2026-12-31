<?php

/*
 * DURG-FW kit 144: changes from DURG-CMS that go back by themselves unless they are confirmed.
 *
 *   POST api/durgcms/safeapply/begin    {"seconds": 60-900}  -> {"status":"ok","id":...,"deadline":...}
 *   POST api/durgcms/safeapply/confirm  {"id":...}
 *   POST api/durgcms/safeapply/cancel   {"id":...}           taken back now
 *   GET  api/durgcms/safeapply/status[?id=...]               state: pending, confirmed, rolled_back or none
 *
 * The work is done by scripts/durg/safeapply.php through configd. Privilege "DURG-CMS: Safe apply"
 * (api-durgcms-safeapply), manage tier only.
 */

namespace OPNsense\DurgCms\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class SafeapplyController extends ApiControllerBase
{
    private function by()
    {
        return preg_replace('/[^A-Za-z0-9._@-]/', '', (string)$this->getUserName()) . '@' .
            preg_replace('/[^0-9A-Fa-f.:]/', '', (string)($_SERVER['REMOTE_ADDR'] ?? '?'));
    }

    private function answer($o)
    {
        $r = json_decode(trim((string)$o), true);
        return is_array($r) && isset($r['status']) ? $r : ['status' => 'failed', 'message' => 'no answer from the backend (configd)'];
    }

    private function body($key)
    {
        $b = json_decode((string)$this->request->getRawBody(), true);
        $v = is_array($b) ? ($b[$key] ?? '') : '';
        return is_scalar($v) ? (string)$v : '';
    }

    public function beginAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => 'POST required'];
        }
        $s = $this->body('seconds');
        if (!preg_match('/^[0-9]{2,3}$/', $s)) {
            return ['status' => 'failed', 'message' => 'seconds must be 60 to 900'];
        }
        return $this->answer((new Backend())->configdpRun('durgcms safeapply begin', [$s, $this->by()]));
    }

    public function confirmAction()
    {
        $id = $this->body('id');
        if (!$this->request->isPost() || !preg_match('/^[0-9a-f]{32}$/', $id)) {
            return ['status' => 'failed', 'message' => 'POST with the id of the change required'];
        }
        return $this->answer((new Backend())->configdpRun('durgcms safeapply confirm', [$id, $this->by()]));
    }

    public function cancelAction()
    {
        $id = $this->body('id');
        if (!$this->request->isPost() || !preg_match('/^[0-9a-f]{32}$/', $id)) {
            return ['status' => 'failed', 'message' => 'POST with the id of the change required'];
        }
        return $this->answer((new Backend())->configdpRun('durgcms safeapply cancel', [$id, $this->by()]));
    }

    public function statusAction()
    {
        $id = (string)$this->request->get('id');
        return $this->answer((new Backend())->configdpRun('durgcms safeapply status', [preg_match('/^[0-9a-f]{32}$/', $id) ? $id : '-']));
    }
}
