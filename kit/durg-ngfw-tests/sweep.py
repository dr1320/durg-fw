"""Screenshots of the main GUI pages for the administrator manual (man-*.png)."""
import ngfw
PAGES = [
    ('man-01-interfaces-assign', '/ui/interfaces/assignment', 900), ('man-02-interfaces-overview', '/ui/interfaces/overview', 1000),
    ('man-03-vlan', '/ui/interfaces/vlan', 800), ('man-04-vip', '/ui/interfaces/vip', 800),
    ('man-05-system-general', '/system_general.php', 1300), ('man-06-system-admin', '/system_advanced_admin.php', 1500),
    ('man-07-outbound-nat', '/ui/firewall/source_nat', 900), ('man-08-dnsbl', '/ui/unbound/dnsbl', 900),
    ('man-09-unbound-general', '/ui/unbound/general', 1100), ('man-10-dnsmasq', '/ui/dnsmasq/settings#general', 1100),
    ('man-11-cicap', '/ui/cicap/general/index', 900), ('man-12-hasync', '/ui/core/hasync', 1000),
    ('man-13-trust-certs', '/ui/trust/cert', 800), ('man-14-cron', '/ui/cron', 800),
    ('man-15-ping', '/ui/diagnostics/ping', 800), ('man-16-durgcms', '/ui/durgcms/', 1100),
    ('man-17-durgcms-report', '/ui/durgcms/report', 1100), ('man-18-captiveportal', '/ui/captiveportal', 800),
    ('man-19-chrony', '/ui/chrony/general/index', 900), ('man-20-ids-rules', '/ui/ids#rules', 1000),
    ('man-21-ids-download', '/ui/ids#settings', 1000), ('man-22-ai-assistant', '/ui/durgai/index/assistant', 1000),
    ('man-23-ai-suggestions', '/ui/durgai/index/suggestions', 1000), ('man-24-ai-settings', '/ui/durgai/', 1100),
    ('man-25-users', '/ui/auth/user', 800), ('man-26-groups', '/ui/auth/group', 800),
    ('man-27-logging', '/ui/syslog', 900), ('man-28-firewall-log', '/ui/diagnostics/firewall/log', 1000),
    ('man-29-gateways', '/ui/routing/configuration', 800), ('man-30-wireguard-peers', '/ui/wireguard/general#peers', 800),
]
for name, path, h in PAGES:
    print(name, ngfw.shot(name, path, h, 7000))
