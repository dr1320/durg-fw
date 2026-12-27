<?php

/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause, see DurgAI.php.
 */

namespace OPNsense\DurgAI\Api;

use OPNsense\Base\ApiMutableModelControllerBase;

class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'durgai';
    protected static $internalModelClass = 'OPNsense\DurgAI\DurgAI';
}
