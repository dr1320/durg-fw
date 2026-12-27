<?php

/*
 * DURG-FW kit .51 / 141 / 142: Reporting: Security report (data).
 *
 *   GET api/durgcms/report/get?days=1|7|30                     make a report for the period
 *   GET api/durgcms/report/get?from=YYYY-MM-DD&to=YYYY-MM-DD    ... for a custom range (UTC days, at most 31)
 *       -> {status, id, report: <JSON text>, fingerprint: <sha256 of that text>}
 *   GET api/durgcms/report/archive                             the archived reports (newest 30: manual and scheduled)
 *   GET api/durgcms/report/download?id=<id>                    one archived report {report, fingerprint, meta}
 *   POST api/durgcms/report/mail  id=<id>                      e-mail an archived report now (kept in the outbox on failure)
 *   POST api/durgcms/report/mailtest                           send a test e-mail with the saved mail settings
 *   GET api/durgcms/report/outbox                              e-mails waiting for the mail server (kit 143)
 *
 * Backend: configd "durgcms report make|list|get" (report-run.php). Every report is archived and its fingerprint
 * written to the system log with the user (durg-report). The report text has < > & ' as \u escapes (TR-141-01
 * F6: this API layer HTML-escapes them in answers to browsers, which changed the text after fingerprinting).
 * Privilege "Reporting: Security report" (page-reporting-durg-security); DURG-CMS reads the archive with
 * "DURG-CMS: Security reports" (api-durgcms-reports).
 */

namespace OPNsense\DurgCms\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class ReportController extends ApiControllerBase
{
    private function who()
    {
        return preg_replace('/[^A-Za-z0-9@._:-]/', '', (string)$this->getUserName() . '@' . (string)($_SERVER['REMOTE_ADDR'] ?? '?'));
    }

    private function run($args)
    {
        $args = array_pad($args, 4, '-');   // the configd action always takes four parameters
        $r = json_decode(trim((string)(new Backend())->configdpRun('durgcms report', $args, false, 180)), true);
        return is_array($r) ? $r : ['status' => 'failed', 'message' => 'no answer from the report backend (configd)'];
    }

    public function getAction()
    {
        $from = (string)$this->request->get('from', null, '');
        $to = (string)$this->request->get('to', null, '');
        if ($from !== '' || $to !== '') {
            if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $from) || !preg_match('/^\d{4}-\d{2}-\d{2}$/', $to)) {
                return ['status' => 'failed', 'message' => 'from and to must be dates (YYYY-MM-DD)'];
            }
            $a = strtotime($from . 'T00:00:00Z');
            $b = strtotime($to . 'T00:00:00Z');
            if ($a === false || $b === false || $b < $a || $b - $a > 30 * 86400 || $a > time()) {
                return ['status' => 'failed', 'message' => 'the range must be 1 to 31 days and start in the past'];
            }
            $period = $from . ':' . $to;
        } else {
            $days = (int)$this->request->get('days', 'int', 1);
            $period = (string)(in_array($days, [1, 7, 30], true) ? $days : 1);
        }
        return $this->run(['make', $period, $this->who(), 'manual']);
    }

    public function archiveAction()
    {
        return $this->run(['list']);
    }

    public function downloadAction()
    {
        $id = (string)$this->request->get('id', null, '');
        if (!preg_match('/^\d{8}T\d{6}Z-[0-9a-f]{8}$/', $id)) {
            return ['status' => 'failed', 'message' => 'no such report'];
        }
        return $this->run(['get', $id]);
    }

    public function mailAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => 'POST only'];
        }
        $id = (string)$this->request->getPost('id', null, '');
        if (!preg_match('/^\d{8}T\d{6}Z-[0-9a-f]{8}$/', $id)) {
            return ['status' => 'failed', 'message' => 'no such report'];
        }
        return $this->run(['mail', $id, $this->who()]);
    }

    public function mailtestAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'message' => 'POST only'];
        }
        return $this->run(['mailtest', $this->who()]);
    }

    public function outboxAction()
    {
        return $this->run(['outbox']);
    }
}
