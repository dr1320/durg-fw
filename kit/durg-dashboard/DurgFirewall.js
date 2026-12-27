/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * Dashboard widget "Firewall activity" (kit .53; kit 142: the shared report section DurgSections.firewall,
 * also used by Reporting: Security report).
 */

import {firewall, sectionWidget} from './DurgSections.js';

export default sectionWidget('durgfirewall', d => firewall(d, 1), ['/ui/diagnostics/firewall/log', 'Open the live log']);
