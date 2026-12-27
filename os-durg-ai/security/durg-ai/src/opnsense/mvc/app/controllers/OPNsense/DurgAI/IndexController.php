<?php

/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause, see DurgAI.php.
 */

namespace OPNsense\DurgAI;

class IndexController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->settingsForm = $this->getForm('settings');
        $this->view->pick('OPNsense/DurgAI/index');
    }

    public function overviewAction()
    {
        $this->view->pick('OPNsense/DurgAI/overview');
    }

    public function suggestionsAction()
    {
        $this->view->pick('OPNsense/DurgAI/suggestions');
    }

    public function assistantAction()
    {
        $this->view->pick('OPNsense/DurgAI/assistant');
    }
}
