/*
 * Copyright (C) 2026 DURG Networks
 * All rights reserved. BSD 2-Clause.
 *
 * Dashboard widget (kit 142): the shared report section DurgSections.vpn, also used by Reporting: Security report.
 */

import {vpn, sectionWidget} from './DurgSections.js';

export default sectionWidget('durgvpn', d => vpn(d), ['/ui/wireguard/diagnostics/', 'Open: VPN status']);
