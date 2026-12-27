#!/usr/bin/env python3
"""
DURG-FW kit .52: functional names instead of software names in the web GUI.

    durg-gui-names.py [--dry-run] [--list FILE] DIR [DIR ...]

Only text that the GUI displays is changed:
  - XML: <label>, <help>, <hint>, <title>, <description>, <header>, <VisibleName>, the
    VisibleName="..." attribute, and <name> in ACL.xml (privilege names); a Menu.xml entry
    that has no VisibleName and is named after a product gets a VisibleName;
  - PHP / volt / inc: string literals passed to gettext(), ngettext() and lang._().
Code, paths, URLs, configuration keys, service and process names are never touched: a name is
replaced only as a whole word that is not part of a path, file name, option or identifier.

Prints one line per changed string (file, before, after) to --list; exit 0. With --dry-run
nothing is written.
"""

import os
import re
import sys

# (pattern, label form, prose form). Ordered: longer phrases first. In a "label" (short text
# without a sentence) the label form is used; inside sentences the prose form, capitalised at
# the start of a sentence.
RULES = [
    # IDS / IPS
    (r"Suricata EVE log", "IDS/IPS event log", "the IDS/IPS event log"),
    (r"Suricata|suricata", "Intrusion Prevention", "the IDS/IPS engine"),
    # antivirus
    (r"ClamAV [Dd]aemon", "Antivirus Engine", "the antivirus engine"),
    (r"ClamAV engine", "Antivirus engine", "the antivirus engine"),
    (r"ClamAV plugin", "Antivirus plugin", "the antivirus plugin"),
    (r"Clam[Aa][Vv]", "Antivirus", "the antivirus engine"),
    (r"clamd (?:daemon|service)", "Antivirus Engine", "the antivirus engine"),
    (r"clamd", "Antivirus Engine", "the antivirus engine"),
    (r"[Ff]resh[Cc]lam (?:daemon|service)", "Antivirus Signature Updates", "the antivirus signature updater"),
    (r"[Ff]resh[Cc]lam", "Antivirus Signature Updates", "the antivirus signature updater"),
    (r"(?:C-ICAP|c-icap|C-Icap) (?:server|service|daemon)", "Web Content Scanning", "the web content scanner"),
    (r"C-ICAP|c-icap|C-Icap", "Web Content Scanning", "the web content scanner"),
    # web proxy
    (r"Squid [Ww]eb [Pp]roxy", "Web Proxy", "the web proxy"),
    (r"local squid", "local Web Proxy", "the local web proxy"),
    (r"Squid [Pp]roxy", "Web Proxy", "the web proxy"),
    (r"Squid|squid", "Web Proxy", "the web proxy"),
    # RADIUS
    (r"(?:FreeRADIUS|FreeRadius|Freeradius)(?= (?:Client|User|client|user)s?\b)", "RADIUS", "RADIUS"),
    (r"FreeRADIUS|FreeRadius|Freeradius", "RADIUS Authentication Server", "the RADIUS server"),
    # DNS / DHCP
    (r"Unbound DNS", "DNS Resolver", "the DNS resolver"),
    (r"Unbound", "DNS Resolver", "the DNS resolver"),
    (r"Dnsmasq DNS ?(?:&amp;|&|/|and) ?DHCP", "DNS Forwarder & DHCP", "the DNS forwarder and DHCP server"),
    (r"Dnsmasq DHCP", "DHCP (DNS Forwarder)", "the DHCP server of the DNS forwarder"),
    (r"Dnsmasq|DNSmasq", "DNS Forwarder", "the DNS forwarder"),
    (r"Kea ?\(v4\)|Kea DHCPv4", "DHCPv4", "the DHCPv4 server"),
    (r"Kea ?\(v6\)", "DHCPv6", "the DHCPv6 server"),
    (r"Kea DHCPv6", "DHCPv6", "the DHCPv6 server"),
    (r"Kea DHCP", "DHCP Server", "the DHCP server"),
    (r"ISC / KEA DHCP", "DHCP", "the DHCP server"),
    (r"Kea|KEA", "DHCP Server", "the DHCP server"),
    (r"ISC DHCPv4|ISC DHCP4", "DHCPv4", "the DHCPv4 server"),
    (r"ISC DHCPv6", "DHCPv6", "the DHCPv6 server"),
    (r"ISC DHCP", "DHCP", "the DHCP server"),
    (r"dhcp6c", "DHCPv6 client", "the DHCPv6 client"),
    (r"Radvd|radvd", "Router Advertisements", "the router advertisement service"),
    # time
    (r"Chrony time daemon", "Time Synchronisation", "the time synchronisation service"),
    (r"Chrony|chronyd", "Time Synchronisation", "the time synchronisation service"),
    (r"NTPd|Ntpd|ntpd|OpenNTPD", "Time Synchronisation", "the time synchronisation service"),
    # monitoring and system services
    (r"Monit System Monitoring", "Service Monitor", "the service monitor"),
    (r"Monit (?:[Dd]aemon|[Ss]ervice)(?! [Cc]heck)", "Service Monitor", "the service monitor"),
    (r"Monit", "Service Monitor", "the service monitor"),
    (r"(?:LLDPd|Lldpd|lldpd) daemon", "Neighbour Discovery (LLDP)", "the neighbour discovery (LLDP) service"),
    (r"LLDPd|Lldpd|lldpd", "Neighbour Discovery (LLDP)", "the neighbour discovery (LLDP) service"),
    (r"Wazuh Agent|Wazuh agent", "Security Monitoring Agent", "the security monitoring agent"),
    (r"ossec|OSSEC", "Security Monitoring Agent", "the security monitoring agent"),
    (r"Wazuh [Mm]anager", "Security Monitoring Server", "the security monitoring server"),
    (r"Wazuh", "Security Monitoring", "the security monitoring server"),
    (r"Syslog [Ss]ervice \([Ss]yslog-ng\)", "System Logging (Syslog)", "the system logging service (syslog)"),
    (r"[Ss]yslog-ng", "System Logging", "the system logging service"),
    (r"The configd environment", "The configuration service environment", "the configuration service environment"),
    (r"Configd|configd", "Configuration Service", "the configuration service"),
    (r"The powerd utility", "The power management service", "the power management service"),
    (r"powerd utility", "Power Management", "the power management service"),
    (r"Powerd|powerd", "Power Management", "the power management service"),
    (r"QEMU [Gg]uest [Aa]gent", "Virtualisation Guest Agent", "the virtualisation guest agent"),
    (r"Hostwatch|hostwatch", "Host Discovery", "host discovery"),
    (r"llama\.cpp|llama-server", "DURG AI language model", "the DURG AI language model"),
    (r"Qwen[0-9.]*", "DURG AI language model", "the DURG AI language model"),
    (r"Quagga Routing|FRR Routing", "Dynamic Routing", "dynamic routing"),
    (r"FRR|Quagga", "Dynamic Routing", "the routing engine"),
    (r"(?:HAProxy|HaProxy) [Ll]oad [Bb]alancer", "Load Balancer", "the load balancer"),
    (r"HAProxy|HaProxy", "Load Balancer", "the load balancer"),
    (r"OpenSSH", "Secure Shell", "the SSH server"),
    (r"Net-SNMP AgentX", "SNMP AgentX", "SNMP AgentX"),
    (r"Net-SNMP [Dd]aemon", "SNMP Agent", "the SNMP agent"),
    (r"Net-SNMP|snmpd", "SNMP Agent", "the SNMP agent"),
    (r"strongSwan|StrongSwan|Strongswan", "IPsec", "the IPsec engine"),
]

NOUNS = {"service", "services", "daemon", "daemons", "process", "processes", "configuration", "implementation",
         "statistics", "verbose", "default", "defaults", "pinger", "version", "application", "flow", "documentation",
         "arm", "compatibility", "blocklist", "environment", "httpd", "log", "logs", "dhcp", "plugin", "settings",
         "metrics", "events", "remote", "instance", "status", "options", "option", "cache", "cluster", "profile",
         "database", "databases", "signatures", "rules", "detections"}
DETERMINERS = {"a", "an", "the", "no", "any", "your", "our", "each", "every"}
# adjectives before "<name> <noun>" ("the current Squid implementation", "which FRR daemons")
ADJECTIVES = {"main", "current", "optional", "which", "integrated", "local", "default", "new", "external", "own",
              "separate", "standard", "running", "built-in", "global"}

# a name must not be part of a path, file name, URL, option, identifier or code
NOT_BEFORE = r"(?<![\w/.\-$@=:])"
NOT_AFTER = r"(?![\w/\-]|\.[A-Za-z0-9])"
COMPILED = [(re.compile(NOT_BEFORE + "(?:" + p + ")" + NOT_AFTER), lab, pro) for p, lab, pro in RULES]

# Menu.xml entries named after a product (tag name shown when there is no VisibleName)
MENU_TAGS = {
    "ClamAV": "Antivirus", "FreeRADIUS": "RADIUS Authentication Server", "Chrony": "Time Synchronisation",
    "Monit": "Service Monitor", "LLDPd": "Neighbour Discovery (LLDP)", "SMART": "Disk Health",
    "WazuhAgent": "Security Monitoring Agent", "Unbound": "DNS Resolver", "Dnsmasq": "DNS Forwarder & DHCP",
    "KeaDHCP": "DHCP Server", "Keav4": "DHCPv4", "Keav6": "DHCPv6", "SquidWebProxy": "Web Proxy",
    "CICAP": "Web Content Scanning", "Squid": "Web Proxy", "FRR": "Dynamic Routing", "Quagga": "Dynamic Routing",
    "QemuGuestAgent": "Virtualisation Guest Agent", "Syslogng": "System Logging", "Suricata": "Intrusion Prevention",
    "Net-SNMP": "SNMP Agent", "DHCRelay": "DHCP Relay",
}
# Menu.xml entries whose VisibleName is the name of an outside service: (shown now, shown instead)
MENU_VISIBLE = {"OpenDNS": ("OpenDNS", "DNS Filtering (OpenDNS)")}

XML_TAGS = ("label", "help", "hint", "title", "description", "header", "VisibleName")
XML_TEXT = re.compile(r"(<(%s)>)([^<]*)(</\2>)" % "|".join(XML_TAGS))
ACL_NAME = re.compile(r"(<name>)([^<]*)(</name>)")
VIS_ATTR = re.compile(r'(VisibleName=")([^"]*)(")')
# gettext('...'), ngettext('...', ...), lang._('...') - single or double quoted, escapes kept
LITERAL = re.compile(r"""((?:\bgettext|\bngettext|\blang\._|\bT_)\(\s*)(['"])((?:\\.|(?!\2).)*)(\2)""", re.S)


def is_label(s):
    t = re.sub(r"&[a-z]+;", "&", re.sub(r"<[^>]+>", " ", s)).strip()
    return len(t.split()) <= 6 and not re.search(r"[.!?;]\s|[.!?]$", t)


def sentence_start(s, pos):
    before = re.sub(r"<[^>]+>", "", s[:pos]).rstrip()
    if before.endswith(("e.g.", "i.e.", "etc.", "vs.")):
        return False
    return before == "" or before.endswith((".", "!", "?", "\n"))


def rename(s, xml=False):
    """-> new string (unchanged when no product name is in it). xml: the text is XML (escape &)."""
    if not s or not any(c.isalpha() for c in s):
        return s
    label = is_label(s)
    out = s
    for rx, lab, pro in COMPILED:
        def sub(m):
            # a menu path ("Services: Unbound DNS: General") keeps the label form, also inside a sentence
            if label or m.string[:m.start()].rstrip().endswith(":"):
                return lab.replace("&", "&amp;") if xml else lab
            rep = pro
            prev = m.string[:m.start()].rstrip().lower()
            nxt = re.match(r"\s*([\w’']+)", m.string[m.end():])
            nxt = nxt.group(1) if nxt else ""
            last = prev.split()[-1].lstrip("(\"'") if prev.split() else ""
            noun_follows = nxt.lower() in NOUNS
            # no second article after an article or determiner ("a", "the", "no", "your"), and none
            # after an adjective when the name is used as one ("the current Squid implementation")
            if rep.startswith("the ") and (last in DETERMINERS or (noun_follows and last in ADJECTIVES)):
                rep = rep[4:]
            if noun_follows and rep.split()[-1] == nxt.lower():
                rep = " ".join(rep.split()[:-1])              # "system logging service service"
            if sentence_start(m.string, m.start()):
                rep = rep[0].upper() + rep[1:]
            return rep.replace("&", "&amp;") if xml else rep
        out = rx.sub(sub, out)
    return out


def edit_xml(path, text, changes):
    def fix(m):
        new = rename(m.group(3), xml=True)
        if new != m.group(3):
            changes.append((path, m.group(3), new))
        return m.group(1) + new + m.group(4)
    text = XML_TEXT.sub(fix, text)

    def fixattr(m):
        new = rename(m.group(2), xml=True)
        if new != m.group(2):
            changes.append((path, m.group(2), new))
        return m.group(1) + new + m.group(3)
    text = VIS_ATTR.sub(fixattr, text)
    if "/widgets/Metadata/" in path.replace(os.sep, "/"):
        # dashboard widgets: every element inside <translations> is displayed text
        def fixblock(b):
            def fixel(m):
                new = rename(m.group(3), xml=True)
                if new != m.group(3):
                    changes.append((path, m.group(3), new))
                return m.group(1) + new + m.group(4)
            return b.group(1) + re.sub(r"(<([A-Za-z0-9_]+)>)([^<]*)(</\2>)", fixel, b.group(2)) + b.group(3)
        text = re.sub(r"(<translations>)(.*?)(</translations>)", fixblock, text, flags=re.S)
    if os.path.basename(path) == "ACL.xml":
        def fixname(m):
            new = rename(m.group(2), xml=True)
            if new != m.group(2):
                changes.append((path, m.group(2), new))
            return m.group(1) + new + m.group(3)
        text = ACL_NAME.sub(fixname, text)
    if os.path.basename(path) == "Menu.xml":
        def addvis(m):
            tag, attrs = m.group(2), m.group(3) or ""
            if tag in MENU_TAGS and "VisibleName=" not in attrs:
                vis = MENU_TAGS[tag].replace("&", "&amp;")
                changes.append((path, "<%s> (menu entry)" % tag, vis))
                return '%s<%s VisibleName="%s"%s' % (m.group(1), tag, vis, attrs)
            if tag in MENU_VISIBLE and ('VisibleName="%s"' % MENU_VISIBLE[tag][0]) in attrs:
                old, vis = MENU_VISIBLE[tag]
                changes.append((path, "<%s> (menu entry)" % tag, vis))
                return '%s<%s%s' % (m.group(1), tag, attrs.replace('VisibleName="%s"' % old, 'VisibleName="%s"' % vis, 1))
            return m.group(0)
        text = re.sub(r"(^\s*)<([A-Za-z][A-Za-z0-9_-]*)((?:\s[^>]*)?)(?=/?>)", addvis, text, flags=re.M)
    return text


def edit_code(path, text, changes):
    def fix(m):
        q = m.group(2)
        new = rename(m.group(3))
        if q in new.replace("\\" + q, ""):
            return m.group(0)          # would break the quoting
        if new != m.group(3):
            changes.append((path, m.group(3), new))
        return m.group(1) + q + new + m.group(4)
    return LITERAL.sub(fix, text)


def main(argv):
    dry = "--dry-run" in argv
    listfile = None
    if "--list" in argv:
        listfile = argv[argv.index("--list") + 1]
    dirs = [a for i, a in enumerate(argv) if not a.startswith("--") and (i == 0 or argv[i - 1] != "--list")]
    changes = []
    nfiles = 0
    for root in dirs:
        for dp, dn, fn in os.walk(root):
            dn[:] = [d for d in dn if d not in (".git", "contrib", "locale", "tests", "work")]
            for f in fn:
                ext = f.rsplit(".", 1)[-1]
                if ext not in ("xml", "php", "inc", "volt"):
                    continue
                p = os.path.join(dp, f)
                try:
                    text = open(p, encoding="utf-8").read()
                except (OSError, UnicodeDecodeError):
                    continue
                before = len(changes)
                new = edit_xml(p, text, changes) if ext == "xml" else text
                if ext in ("php", "inc", "volt"):
                    new = edit_code(p, new, changes)
                if new != text:
                    nfiles += 1
                    if not dry:
                        with open(p, "w", encoding="utf-8") as fh:
                            fh.write(new)
                elif len(changes) != before:
                    del changes[before:]
    out = open(listfile, "w", encoding="utf-8") if listfile else sys.stdout
    for p, a, b in changes:
        out.write("%s\n  - %s\n  + %s\n" % (p, a.replace("\n", " ")[:300], b.replace("\n", " ")[:300]))
    if listfile:
        out.close()
    print("durg-gui-names: %d strings in %d files%s" % (len(changes), nfiles, " (dry run)" if dry else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
