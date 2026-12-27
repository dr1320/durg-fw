<?php

/*
 * DURG-FW kit .50: status summary for DURG-CMS.
 *
 *   GET api/durgcms/status/summary   IDS/IPS, antivirus, signature ages, integrity, failed logins,
 *                                    certificate, disk and block counter in one JSON (read only)
 *
 * The backend is /usr/local/opnsense/scripts/durg/status-summary.php through configd
 * (durgcms status summary); it caches its result for 4 minutes. Access needs the privilege
 * "DURG-CMS: Status summary" (api-durgcms-status), which both DURG-CMS tiers (monitor, manage) hold.
 */

namespace OPNsense\DurgCms\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class StatusController extends ApiControllerBase
{
    public function summaryAction()
    {
        $o = (new Backend())->configdRun('durgcms status summary', false, 60);
        $r = json_decode(trim((string)$o), true);
        if (!is_array($r) || !isset($r['schema'])) {
            return ['status' => 'failed', 'message' => 'no summary from the backend (configd)'];
        }
        return $r;
    }
}
