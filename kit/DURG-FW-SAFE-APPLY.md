# DURG-FW kit 144 - safe apply, time-limited blocks and privileges after an update

For DURG-CMS 3.3. A unit names what it offers in `features` of `api/durgcms/status/summary`
(`safeapply`, `block`, `vpn_peer_key`); DURG-CMS uses nothing that a unit does not name.

## Safe apply: a change that goes back by itself

OPNsense has an apply call only: rules that cut DURG-CMS off stay until somebody drives to the site. With kit 144:

1. `POST api/durgcms/safeapply/begin {"seconds": 60-900}` saves the aliases, firewall rules and NAT and starts the clock.
2. DURG-CMS sends and applies its changes with the normal API.
3. DURG-CMS reads the result over a **new** connection and calls `confirm`. Nothing goes back.
4. Without a confirmation, cron restores the three sections at most one minute after the end and reloads the rules.

- Cron calls `scripts/durg/safeapply.php tick` directly. When configd does not answer, the rules are loaded with
  `rc.filter_configure`. `begin` is refused when cron does not run.
- A restart during the window takes the change back before the rules are loaded (`rc.syshook.d/early/31-durg-safeapply`).
- One change at a time. While it waits, `rc.filter_synchronize` does not send the configuration to the HA partner.
- Only aliases, firewall rules and NAT go back. **A change that an administrator makes to them on the unit during the window
  goes back too**; it stays in System: Configuration: History.
- State: `/var/db/durg-safeapply` (0700). Log: syslog `durg-safeapply` (facility auth) with who, when and why.

By hand: `configctl durgcms safeapply status -`, `configctl durgcms safeapply cancel ID admin`.

## Time-limited blocks

`api/durgcms/block/{add,remove,list}` puts single addresses into the pf table `durg_cms_deny`. An automatic rule drops them
right after the DURG-CMS access rule, so a block cannot cut DURG-CMS off. The configuration is not changed and the
filter is not reloaded. Each address has its own end (60 seconds to 30 days, at most 2000 addresses); the unit ends it by
itself, also without DURG-CMS, and loads the table again after a restart. Open connections of a blocked address end.
Refused: addresses of the unit or of DURG-CMS, loopback, link-local, multicast and reserved addresses.
State: `/var/db/durg-cmsblock/blocks.json`. Log: syslog `durg-cmsblock`.

## Privileges after an update

Both functions have their own privilege (`api-durgcms-safeapply`, `api-durgcms-block`, manage tier). After an update an
enrolled unit gives its `durg-cms` group the list of the new release (`durg-cms-enroll --sync-privileges`, boot hook
`start/92-durg-cmsprivs`): only when the list changed, only for the tier chosen at enrollment, never on a unit that is
not enrolled or was revoked. Renewing the enrollment for new privileges is no longer needed.

## Tests

`php kit/tests/kit144.php` runs the three parts with stand-ins for the configuration, configctl, cron and pfctl.
To check on a lab unit:

| Check | Expected |
|---|---|
| Update from 143, then `durg-verify.sh` | no FAIL; group `durg-cms` holds 62 privileges (manage) |
| `begin` with 60 seconds, add a rule that blocks everything, wait | the rule is gone after at most 2 minutes, DURG-CMS reaches the unit again |
| The same with `confirm` | the rule stays |
| `begin`, change a rule, pull the power | the old rules after the boot |
| HA pair: `begin`, then "Synchronize" | nothing reaches the partner; syslog says why |
| `block/add` for a test client, then reload the filter and restart | the client stays blocked until the end, then not |
