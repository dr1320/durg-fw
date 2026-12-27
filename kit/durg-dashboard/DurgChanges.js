/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * Dashboard widget (kit 142): the shared report section DurgSections.changes, also used by Reporting: Security report.
 */

import {changes, sectionWidget} from './DurgSections.js';

export default sectionWidget('durgchanges', d => changes(d, 10), ['/ui/core/backup/history/this', 'Open: Configuration history']);
