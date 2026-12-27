<?php

/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause, see DurgAI.php.
 */

namespace OPNsense\DurgAI\Api;

use OPNsense\Base\ApiMutableServiceControllerBase;

class ServiceController extends ApiMutableServiceControllerBase
{
    protected static $internalServiceClass = '\OPNsense\DurgAI\DurgAI';
    protected static $internalServiceTemplate = 'OPNsense/DurgAI';
    protected static $internalServiceEnabled = 'general.enabled';
    protected static $internalServiceName = 'durgai';
}
