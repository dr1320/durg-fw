<?php

/*
 * DURG-FW kit .51: Reporting: Security report (page).
 */

namespace OPNsense\DurgCms;

class ReportController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->title = gettext('Security report');
        $this->view->formSchedule = $this->getForm('reportSchedule');   // kit 142
        $this->view->pick('OPNsense/DurgCms/report');
    }
}
