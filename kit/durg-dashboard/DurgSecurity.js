/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * Dashboard widget (kit 142): the shared report section DurgSections.security, also used by Reporting: Security report.
 */

import {security, sectionWidget} from './DurgSections.js';

export default sectionWidget('durgsecurity', d => security(d), ['/ui/durgcms/report', 'Open: Security report']);
