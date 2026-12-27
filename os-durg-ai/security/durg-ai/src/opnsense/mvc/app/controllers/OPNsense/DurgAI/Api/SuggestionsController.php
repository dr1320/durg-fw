<?php

/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause, see DurgAI.php.
 */

namespace OPNsense\DurgAI\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

/**
 * Suggestions live outside config.xml (/var/db/durg-ai/suggestions.json) and
 * are only read and changed through configd, which runs the checks: the GUI
 * never touches pf or the suggestion store itself.
 */
class SuggestionsController extends ApiControllerBase
{
    private const ID_PATTERN = '/^[a-f0-9]{16,64}$/';

    private function backendJson($action, $params = [])
    {
        $backend = new Backend();
        $out = empty($params) ? $backend->configdRun($action) : $backend->configdpRun($action, $params);
        $data = json_decode((string)$out, true);
        return is_array($data) ? $data : ['status' => 'error', 'message' => 'no response from configd'];
    }

    private function userName()
    {
        $user = (string)$this->session->get('Username');
        return preg_match('/^[A-Za-z0-9._@\-]{1,64}$/', $user) ? $user : 'unknown';
    }

    public function searchAction()
    {
        $data = $this->backendJson('durgai suggestions list');
        $items = isset($data['items']) && is_array($data['items']) ? $data['items'] : [];
        $kind = (string)$this->request->get('kind');
        if (in_array($kind, ['alert_group', 'anomaly', 'rule_draft', 'config_audit', 'model_update'], true)) {
            $items = array_values(array_filter($items, function ($i) use ($kind) {
                return isset($i['kind']) && $i['kind'] === $kind;
            }));
        }
        $status = (string)$this->request->get('status');
        if (in_array($status, ['pending', 'approved', 'rejected', 'resolved'], true)) {
            $items = array_values(array_filter($items, function ($i) use ($status) {
                return isset($i['status']) && $i['status'] === $status;
            }));
        }
        return $this->searchRecordsetBase(
            $items,
            ['id', 'time', 'kind', 'severity', 'score', 'title', 'status', 'source', 'action'],
            'time',
            null,
            SORT_NATURAL
        );
    }

    public function getAction($id = null)
    {
        if ($id === null || !preg_match(self::ID_PATTERN, $id)) {
            return ['status' => 'error', 'message' => 'invalid id'];
        }
        return $this->backendJson('durgai suggestions show', [$id]);
    }

    public function summaryAction()
    {
        return $this->backendJson('durgai suggestions summary');
    }

    public function approveAction($id = null)
    {
        return $this->decide('approve', $id);
    }

    public function rejectAction($id = null)
    {
        return $this->decide('reject', $id);
    }

    private function decide($verb, $id)
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => 'POST required'];
        }
        if ($id === null || !preg_match(self::ID_PATTERN, $id)) {
            return ['status' => 'error', 'message' => 'invalid id'];
        }
        return $this->backendJson('durgai suggestions ' . $verb, [$id, $this->userName()]);
    }
}
