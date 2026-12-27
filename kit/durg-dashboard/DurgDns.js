/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * Dashboard widget (kit 142): the shared report section DurgSections.dns, also used by Reporting: Security report.
 */

import {dns, sectionWidget} from './DurgSections.js';

export default sectionWidget('durgdns', d => dns(d), ['/ui/unbound/dnsbl/index', 'Open: DNS blocklist']);
