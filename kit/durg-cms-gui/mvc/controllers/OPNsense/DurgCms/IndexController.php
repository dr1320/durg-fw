<?php

/*
 * DURG-FW kit .47: System: DURG-CMS (enrollment with the DURG-CMS central management).
 */

namespace OPNsense\DurgCms;

class IndexController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->title = gettext('DURG-CMS');
        $this->view->pick('OPNsense/DurgCms/index');
    }
}
