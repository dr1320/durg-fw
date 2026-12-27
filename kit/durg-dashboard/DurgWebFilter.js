/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * Dashboard widget (kit 142): the shared report section DurgSections.webfilter, also used by Reporting: Security report.
 */

import {webfilter, sectionWidget} from './DurgSections.js';

export default sectionWidget('durgwebfilter', d => webfilter(d), ['/ui/proxy', 'Open: Web proxy']);
