<?php

/*
 * DURG-FW kit 144: addresses that DURG-CMS blocks for a limited time. No configuration change, no filter reload.
 *
 *   POST api/durgcms/block/add     {"address":..., "seconds": 60-2592000}   a second call changes the end
 *   POST api/durgcms/block/remove  {"address":...}
 *   GET  api/durgcms/block/list
 *
 * The work is done by scripts/durg/cmsblock.php through configd. Privilege "DURG-CMS: Blocked addresses"
 * (api-durgcms-block), manage tier only.
 */

namespace OPNsense\DurgCms\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class BlockController extends ApiControllerBase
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

    public function addAction()
    {
        $a = $this->body('address');
        $s = $this->body('seconds');
        if (!$this->request->isPost() || filter_var($a, FILTER_VALIDATE_IP) === false || !preg_match('/^[0-9]{2,7}$/', $s)) {
            return ['status' => 'failed', 'message' => 'POST with address and seconds (60 to 2592000) required'];
        }
        return $this->answer((new Backend())->configdpRun('durgcms block add', [$a, $s, $this->by()]));
    }

    public function removeAction()
    {
        $a = $this->body('address');
        if (!$this->request->isPost() || filter_var($a, FILTER_VALIDATE_IP) === false) {
            return ['status' => 'failed', 'message' => 'POST with address required'];
        }
        return $this->answer((new Backend())->configdpRun('durgcms block remove', [$a, $this->by()]));
    }

    public function listAction()
    {
        return $this->answer((new Backend())->configdRun('durgcms block list'));
    }
}
