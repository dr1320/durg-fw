<?php

/*
 * DURG-FW kit .47: API of the System: DURG-CMS page.
 *
 *   GET  api/durgcms/enroll/status        enrollment state, certificate, waiting files
 *   GET  api/durgcms/enroll/interfaces    interfaces for the access rule
 *   POST api/durgcms/enroll/enroll        first enrollment (writes an encrypted enrollment file)
 *   POST api/durgcms/enroll/renew         new API key, new enrollment file
 *   POST api/durgcms/enroll/update_access DURG-CMS address(es), rule interfaces and ports
 *   POST api/durgcms/enroll/revoke        API user off, keys, access rule, alias and tunnel removed
 *   POST api/durgcms/enroll/cert          install the DURG-CMS enrollment certificate (PEM + fingerprint)
 *   POST api/durgcms/enroll/download      hand an enrollment file to the browser once, then delete it
 *
 * Every action runs /usr/local/sbin/durg-cms-enroll through configd (durgcms gui), as root,
 * with the form fields passed as one base64 JSON parameter. Access needs the privilege
 * "System: DURG-CMS" (page-system-durgcms).
 */

namespace OPNsense\DurgCms\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class EnrollController extends ApiControllerBase
{
    private function call($action, $fields = null, $timeout = 120)
    {
        $req = '-';
        if ($fields !== null) {
            $fields['by'] = 'gui user ' . preg_replace('/[^ -~]/', '', (string)$this->getUserName()) .
                ' from ' . preg_replace('/[^0-9A-Fa-f.:]/', '', (string)($_SERVER['REMOTE_ADDR'] ?? '?'));
            $req = base64_encode(json_encode($fields));
        }
        $o = (new Backend())->configdpRun('durgcms gui', [$action, $req], false, $timeout);
        $r = json_decode(trim((string)$o), true);
        if (!is_array($r)) {
            return ['status' => 'failed', 'output' => gettext('No answer from the backend (configd).')];
        }
        return $r;
    }

    private function post($names)
    {
        $f = [];
        foreach ($names as $n) {
            $v = $this->request->getPost($n);
            $f[$n] = is_array($v) ? array_values(array_map('strval', $v)) : trim((string)$v);
        }
        return $f;
    }

    public function statusAction()
    {
        return $this->call('status', null, 180);
    }

    public function interfacesAction()
    {
        return $this->call('interfaces');
    }

    public function enrollAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'output' => 'POST required'];
        }
        $f = $this->post(['tunnel_ip', 'tier', 'site_type', 'expires', 'cms_address', 'cms_interfaces', 'cms_ports',
            'wg', 'wg_hub_key', 'wg_endpoint', 'wg_net', 'ignore_cert_mismatch', 'reason']);
        $f['wg'] = $f['wg'] === '1';
        $f['ignore_cert_mismatch'] = $f['ignore_cert_mismatch'] === '1';
        /* the readiness audits run during an enrollment can take a few minutes */
        return $this->call('enroll', $f, 900);
    }

    public function renewAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'output' => 'POST required'];
        }
        $f = $this->post(['expires', 'ignore_cert_mismatch', 'reason']);
        $f['ignore_cert_mismatch'] = $f['ignore_cert_mismatch'] === '1';
        return $this->call('renew', $f, 900);
    }

    public function updateAccessAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'output' => 'POST required'];
        }
        return $this->call('update-access', $this->post(['cms_address', 'cms_interfaces', 'cms_ports', 'reason']), 180);
    }

    public function revokeAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'output' => 'POST required'];
        }
        return $this->call('revoke', $this->post(['reason']), 180);
    }

    public function certAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'output' => 'POST required'];
        }
        return $this->call('cert', $this->post(['pem', 'fingerprint', 'reason']));
    }

    public function downloadAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'output' => 'POST required'];
        }
        return $this->call('download', $this->post(['name']));
    }
}
