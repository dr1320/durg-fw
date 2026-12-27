<?php

/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * DURG-FW kit 142: Reporting: Security report > Schedule (api/durgcms/schedule/get, /set).
 * The hourly cron job (configctl durgcms report schedule) makes and delivers the report when it is due.
 */

namespace OPNsense\DurgCms\Api;

use OPNsense\Base\ApiMutableModelControllerBase;

class ScheduleController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'schedule';
    protected static $internalModelClass = 'OPNsense\DurgCms\ReportSchedule';
}
