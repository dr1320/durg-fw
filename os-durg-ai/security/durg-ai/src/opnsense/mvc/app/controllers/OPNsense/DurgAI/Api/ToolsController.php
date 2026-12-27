<?php

/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause, see DurgAI.php.
 */

namespace OPNsense\DurgAI\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

/**
 * Rule assistant (phase 3), "run audit now" (phase 4) and the anomaly /
 * model status (phase 2). draft and audit need the admin privilege
 * (api/durgai/*); status is also in the view privilege.
 */
class ToolsController extends ApiControllerBase
{
    private function json($out)
    {
        $data = json_decode((string)$out, true);
        return is_array($data) ? $data : ['status' => 'error', 'message' => 'no response from configd'];
    }

    private function userName()
    {
        $user = (string)$this->session->get('Username');
        return preg_match('/^[A-Za-z0-9._@\-]{1,64}$/', $user) ? $user : 'unknown';
    }

    public function draftAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => 'POST required'];
        }
        $text = trim((string)$this->request->getPost('request'));
        if (strlen($text) < 5 || strlen($text) > 1000) {
            return ['status' => 'error', 'message' => 'describe the rule in 5 to 1000 characters'];
        }
        /* base64url: free text never reaches the configd command line as text */
        $b64 = rtrim(strtr(base64_encode($text), '+/', '-_'), '=');
        return $this->json((new Backend())->configdpRun('durgai assistant draft', [$b64, $this->userName()]));
    }

    /* "Explain with AI" on the IDS alert details: read-only, the alert fields go to configd as base64url JSON */
    public function explainAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => 'POST required'];
        }
        $alert = json_decode((string)$this->request->getPost('alert'), true);
        if (!is_array($alert)) {
            return ['status' => 'error', 'message' => 'no alert given'];
        }
        $keep = [];
        foreach ($alert as $k => $v) {
            if (is_string($k) && preg_match('/^[a-z_.]{1,32}$/', $k) && (is_string($v) || is_int($v) || is_float($v))) {
                $keep[$k] = mb_substr((string)$v, 0, 150);
            }
        }
        $b64 = rtrim(strtr(base64_encode(json_encode($keep)), '+/', '-_'), '=');
        if (strlen($b64) > 4000) {
            return ['status' => 'error', 'message' => 'alert too large'];
        }
        return $this->json((new Backend())->configdpRun('durgai assistant explain', [$b64]));
    }

    /* rule assistant accuracy test (eval_rules.json), runs in the background */
    public function evalAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => 'POST required'];
        }
        return $this->json((new Backend())->configdRun('durgai assistant eval'));
    }

    public function evalstatusAction()
    {
        return $this->json((new Backend())->configdRun('durgai assistant evalstatus'));
    }

    public function auditAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => 'POST required'];
        }
        return $this->json((new Backend())->configdRun('durgai audit'));
    }

    public function statusAction()
    {
        $backend = new Backend();
        return [
            'status' => 'ok',
            'anomaly' => $this->json($backend->configdRun('durgai anomaly status')),
            'baseline' => $this->json($backend->configdRun('durgai baseline status')),
            'model' => trim((string)$backend->configdRun('durgai model status')),
        ];
    }

    /* planned change (new site, new application): learn a new baseline */
    public function rebaselineAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => 'POST required'];
        }
        return $this->json((new Backend())->configdpRun('durgai baseline rebaseline', [$this->userName()]));
    }

    public function rollbackAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => 'POST required'];
        }
        return $this->json((new Backend())->configdpRun('durgai baseline rollback', [$this->userName()]));
    }
}
