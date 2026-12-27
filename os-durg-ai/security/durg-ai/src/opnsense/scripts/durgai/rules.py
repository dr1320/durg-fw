"""
Copyright (C) 2026 DURG Networks
All rights reserved. BSD 2-Clause.

Strict validator for firewall rule drafts (phase 3). Every draft - from the
rule assistant's model, or from a signed remote bundle - goes through
validate_rule() when it is created AND again when an administrator approves
it. Only these fields exist, each with a closed set of values; anything else
is refused. The rule is always created DISABLED (rule_create.php), so an
administrator reviews it once more in Firewall: Rules before it does anything.
"""

import ipaddress
import re

FIELDS = ('action', 'interface', 'direction', 'ipprotocol', 'protocol', 'source_net',
          'source_port', 'destination_net', 'destination_port', 'log', 'description')
ACTIONS = ('pass', 'block', 'reject')
DIRECTIONS = ('in', 'out')
IPPROTOS = ('inet', 'inet6', 'inet46')
PROTOCOLS = ('any', 'TCP', 'UDP', 'TCP/UDP', 'ICMP', 'IPV6-ICMP')
PORT_PROTOS = ('TCP', 'UDP', 'TCP/UDP')
MGMT_PORTS = {22, 80, 443, 8443}
ALIAS_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,31}$')
PORT_RE = re.compile(r'^([0-9]{1,5})(-([0-9]{1,5}))?$')
# the DURG-FW kit restricts descriptions to printable text without < > (GUI_HARDEN_DESC_FIELD)
DESC_RE = re.compile(r'^[^<>\x00-\x1f\x7f]{0,200}$')
DRAFT_PREFIX = 'DURG AI draft: '

# JSON schema handed to llama.cpp so the model can only produce this shape.
LLM_SCHEMA = {
    'type': 'object',
    'additionalProperties': False,
    'required': ['rule', 'explanation', 'questions'],
    'properties': {
        'rule': {
            'type': 'object',
            'additionalProperties': False,
            'required': list(FIELDS),
            'properties': {
                'action': {'enum': list(ACTIONS)},
                'interface': {'type': 'string'},
                'direction': {'enum': list(DIRECTIONS)},
                'ipprotocol': {'enum': list(IPPROTOS)},
                'protocol': {'enum': list(PROTOCOLS)},
                'source_net': {'type': 'string'},
                'source_port': {'type': 'string'},
                'destination_net': {'type': 'string'},
                'destination_port': {'type': 'string'},
                'log': {'type': 'boolean'},
                'description': {'type': 'string', 'maxLength': 60},
            },
        },
        # bounded, so a talkative model cannot run into max_tokens and cut the JSON off
        'explanation': {'type': 'string', 'maxLength': 300},
        'questions': {'type': 'array', 'maxItems': 3, 'items': {'type': 'string', 'maxLength': 160}},
    },
}


class RuleError(ValueError):
    pass


def _net(value, ctx, what):
    v = str(value or '').strip()
    if v == '' or v.lower() == 'any' or v == '*':
        return 'any'
    if v in ctx['interfaces']:
        return v                                   # that interface's network
    if v.endswith('ip') and v[:-2] in ctx['interfaces']:
        return v                                   # that interface's address
    for key, descr in ctx['interfaces'].items():   # the interface's name, e.g. "DMZ" -> opt2
        if descr and v.lower() == str(descr).lower():
            return key
        if descr and v.lower() == str(descr).lower() + 'ip':
            return key + 'ip'
    if ALIAS_RE.match(v) and v in ctx['aliases']:
        return v
    try:
        if '/' in v:
            n = ipaddress.ip_network(v, strict=False)
            return str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n)
        return str(ipaddress.ip_address(v))
    except ValueError:
        raise RuleError('%s "%s" is not any, an interface, an existing alias or an address' % (what, v[:60]))


def _port(value, ctx, what):
    v = str(value or '').strip()
    if v in ('', 'any', '*'):
        return ''
    if ALIAS_RE.match(v) and v in ctx['aliases']:
        return v
    m = PORT_RE.match(v)
    if not m:
        raise RuleError('%s "%s" is not a port, a range or an existing alias' % (what, v[:30]))
    lo = int(m.group(1))
    hi = int(m.group(3)) if m.group(3) else lo
    if not (1 <= lo <= 65535 and 1 <= hi <= 65535 and lo <= hi):
        raise RuleError('%s out of range' % what)
    return str(lo) if lo == hi else '%d-%d' % (lo, hi)


def _ports(v):
    m = PORT_RE.match(v or '')
    if not m:
        return set()
    lo = int(m.group(1))
    hi = int(m.group(3)) if m.group(3) else lo
    return set(range(lo, hi + 1)) if hi - lo < 70000 else set()


def validate_rule(rule, ctx):
    """-> (clean rule, warnings). Raises RuleError."""
    if not isinstance(rule, dict):
        raise RuleError('rule must be an object')
    extra = set(rule) - set(FIELDS)
    if extra:
        raise RuleError('unknown rule fields: %s' % ', '.join(sorted(extra))[:100])
    if not ctx['interfaces']:
        raise RuleError('no interfaces found in the configuration')

    def pick(name, allowed, default=None):
        v = rule.get(name, default)
        if v not in allowed:
            raise RuleError('%s must be one of %s' % (name, ', '.join(allowed)))
        return v

    iface = rule.get('interface')
    if iface not in ctx['interfaces']:
        raise RuleError('interface must be one of %s' % ', '.join(sorted(ctx['interfaces'])))
    clean = {
        'action': pick('action', ACTIONS),
        'interface': iface,
        'direction': pick('direction', DIRECTIONS, 'in'),
        'ipprotocol': pick('ipprotocol', IPPROTOS, 'inet'),
        'protocol': pick('protocol', PROTOCOLS, 'any'),
        'source_net': _net(rule.get('source_net'), ctx, 'source'),
        'destination_net': _net(rule.get('destination_net'), ctx, 'destination'),
        'source_port': '',
        'destination_port': '',
        'log': bool(rule.get('log', True)) if isinstance(rule.get('log', True), bool) else True,
    }
    if clean['protocol'] in PORT_PROTOS:
        clean['source_port'] = _port(rule.get('source_port'), ctx, 'source port')
        clean['destination_port'] = _port(rule.get('destination_port'), ctx, 'destination port')
    elif _port(rule.get('source_port'), ctx, 'source port') or _port(rule.get('destination_port'), ctx, 'destination port'):
        raise RuleError('ports need protocol TCP, UDP or TCP/UDP')
    desc = str(rule.get('description') or '').strip()
    if desc.startswith(DRAFT_PREFIX):
        desc = desc[len(DRAFT_PREFIX):]
    if not DESC_RE.match(desc):
        raise RuleError('description: at most 200 printable characters, no < or >')
    clean['description'] = desc

    warnings = []
    if clean['direction'] == 'out' and clean['source_net'] == iface:
        # traffic from the interface's own network ENTERS the firewall there: an "out" rule never matches it
        clean['direction'] = 'in'
        warnings.append('Direction changed to "in": traffic from the %s network enters the firewall on %s.' % (iface, iface))
    wanlike = iface == 'wan' or 'wan' in ctx['interfaces'].get(iface, '').lower()
    if clean['action'] == 'pass':
        if wanlike and clean['source_net'] == 'any':
            warnings.append('Allows traffic from ANY internet address on %s.' % iface)
        if clean['source_net'] == 'any' and clean['destination_net'] == 'any':
            warnings.append('Source and destination are both "any".')
        if clean['protocol'] == 'any':
            warnings.append('Matches every protocol.')
        if clean['source_net'] == 'any' and (_ports(clean['destination_port']) & MGMT_PORTS
                                             or (clean['protocol'] in PORT_PROTOS and not clean['destination_port'])):
            warnings.append('May expose management ports (22/80/443/8443) to any source.')
    if not clean['log']:
        warnings.append('Logging is off for this rule.')
    return clean, warnings


# ------------------------------------------------------------------ intent check
# The small model gets some requests wrong in ways that the wording of the request
# settles: the verb ("allow" vs "block"), a named service, a port, an address, the web
# GUI. apply_intent() corrects those fields deterministically, BEFORE validate_rule(),
# and every correction is reported to the administrator as a note.

SERVICES = (
    # (pattern, protocol, port)
    (r'\bdns\b', 'TCP/UDP', '53'),
    (r'\bhttps\b', 'TCP', '443'),
    (r'\bhttp\b', 'TCP', '80'),
    (r'\bssh\b', 'TCP', '22'),
    (r'\btelnet\b', 'TCP', '23'),
    (r'\bsmtp\b', 'TCP', '25'),
    (r'\bntp\b', 'UDP', '123'),
    (r'\b(rdp|remote desktop)\b', 'TCP', '3389'),
    (r'\b(smb|samba|windows file shar\w*)\b', 'TCP', '445'),
    (r'\bftp\b', 'TCP', '21'),
    (r'\bsnmp\b', 'UDP', '161'),
    (r'\bsyslog\b', 'UDP', '514'),
    (r'\bldaps\b', 'TCP', '636'),
    (r'\bldap\b', 'TCP', '389'),
    (r'\bimaps\b', 'TCP', '993'),
    (r'\bimap\b', 'TCP', '143'),
    (r'\bpop3\b', 'TCP', '110'),
    (r'\bmysql\b', 'TCP', '3306'),
    (r'\b(postgres|postgresql)\b', 'TCP', '5432'),
    (r'\bvnc\b', 'TCP', '5900'),
    (r'\brsync\b', 'TCP', '873'),
)
ALLOW_RE = re.compile(r'\b(allow|allows|allowed|permit|permits|let|lets|grant|whitelist|open up|open)\b')
BLOCK_RE = re.compile(r"\b(block|blocks|deny|denies|drop|reject|prevent|prevents|stop|forbid|disallow|"
                      r"restrict|blacklist|isolate|no access|cannot|can't|must not|should not|not be able)\b|"
                      r"\b(do not|don't|never) (allow|let|permit)\b|\bnot allowed\b")
ICMP_RE = re.compile(r'\b(ping|pings|icmp)\b')
GUI_RE = re.compile(r'\b(web ?gui|gui|web interface|web console|admin(istration)? (page|interface|portal)|'
                    r'management (interface|page|portal)|webgui|firewall login page)\b')
FW_RE = re.compile(r'\b(to|reach|reaching|access|accessing|connect|connecting|talk|talking)( to)? the firewall( itself)?\b')
PROTO_TXT_RE = re.compile(r'\b(tcp|udp)\b')
IPV6_RE = re.compile(r'\bipv6\b')
PORT_TXT_RE = re.compile(r'\bports? ([0-9]{1,5}(-[0-9]{1,5})?)\b')
IP_TXT_RE = re.compile(r'(?<![0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?)(?![0-9.])')
ONLY_RE = re.compile(r'\bonly\b|\bexclusively\b|\bnothing else\b')


def _is_specific(v):
    """A single host, network or alias - narrower than any / an interface network."""
    return v not in ('', 'any') and not v.endswith('ip')


def _is_broad(v, ctx):
    """any, or a whole interface network: an address named in the request narrows it."""
    return v in ('', 'any') or v in ctx['interfaces']


def _ip_role(text, start):
    before = text[max(0, start - 40):start]
    # only "the" and a few nouns may stand between the word and the address ("to the log server 10.0.0.50")
    noun = r'(network|net|subnet|lan|vlan|server|servers|host|hosts|machine|pc|address|ip|log|web|mail|file|' \
           r'backup|database|db|printer|camera|nas|client|clients|users|wifi|wi-fi|segment|range)'
    filler = r'\s+(the\s+)?(' + noun + r'\s+){0,2}$|\s*$'
    if re.search(r'\b(from|source)(' + filler + ')', before):
        return 'source'
    if re.search(r'\b(to|into|reach|reaching|access|accessing|towards|destination)(' + filler + ')', before):
        return 'destination'
    # the subject right after the verb is the source ("allow the backup server 10.20.1.5 to ...")
    if re.search(r'^(please\s+)?(allow|permit|let|block|deny|drop|reject|stop|prevent|isolate)(' + filler + ')', before):
        return 'source'
    return None


INTERNAL_NETS = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10',
                                                   '127.0.0.0/8', '169.254.0.0/16', 'fc00::/7', 'fe80::/10', '::1/128')]


def _internal(ip):
    """An address of an internal network (RFC 1918, CGNAT, ULA, loopback, link-local)."""
    return any(ip.version == n.version and ip in n for n in INTERNAL_NETS)


def _iface_mentions(text, ctx):
    """-> [(interface key, match)] for interface keys/names written in the request."""
    out = []
    for key, descr in ctx['interfaces'].items():
        names = {key.lower()} | ({str(descr).lower()} if descr else set())
        names = [n for n in names if re.match(r'^[a-z0-9_ ]{2,32}$', n) and n not in ('wan',)]
        for n in names:
            m = re.search(r'\b' + re.escape(n) + r'\b', text)
            if m:
                out.append((key, m))
                break
    return out


def apply_intent(request, rule, ctx):
    """-> (rule, notes, only). rule is the raw model draft (a dict); it is changed in place
    only where the request's wording is unambiguous. only=True when the request asks for
    "X only" (the caller then drafts the matching block rule)."""
    notes = []
    if not isinstance(rule, dict):
        return rule, notes, False
    text = ' '.join(str(request or '').lower().split())
    iface = rule.get('interface')

    allow, block = bool(ALLOW_RE.search(text)), bool(BLOCK_RE.search(text))
    if re.search(r"\b(do not|don't|never) (allow|let|permit)\b|\bnot allowed\b", text):
        allow = False
    if allow and not block and rule.get('action') != 'pass':
        rule['action'] = 'pass'
        notes.append('Action set to "pass": the request asks to allow traffic.')
    elif block and not allow and rule.get('action') == 'pass':
        rule['action'] = 'block'
        notes.append('Action set to "block": the request asks to block traffic.')

    gui = bool(GUI_RE.search(text))
    if gui and iface in ctx['interfaces']:
        port = str(ctx.get('gui_port') or '443')
        if rule.get('destination_net') != iface + 'ip':
            rule['destination_net'] = iface + 'ip'
            notes.append('Destination set to the firewall address on %s: the request is about the web GUI.' % iface)
        if rule.get('protocol') != 'TCP' or str(rule.get('destination_port') or '') != port:
            rule['protocol'], rule['destination_port'] = 'TCP', port
            notes.append('Destination port set to %s/TCP, the port the web GUI listens on.' % port)
    elif FW_RE.search(text) and iface in ctx['interfaces'] and _is_broad(str(rule.get('destination_net') or 'any'), ctx) \
            and rule.get('destination_net') != iface + 'ip':
        rule['destination_net'] = iface + 'ip'
        notes.append('Destination set to the firewall address on %s: the request is about reaching the firewall itself.' % iface)

    ports = PORT_TXT_RE.findall(text)
    services = [(proto, port) for pat, proto, port in SERVICES if re.search(pat, text)]
    if not gui and not ports and len(services) > 1 and ',' in str(rule.get('destination_port') or ''):
        # a rule matches one port, range or port alias: keep the first service, name the rest
        first, rest = services[0], services[1:]
        rule['destination_port'], rule['protocol'] = first[1], first[0]
        notes.append('Destination port set to %s (%s): a rule holds one port. Also needed: %s - a second rule, '
                     'or a port alias with all the ports.' % (first[1], first[0],
                                                              ', '.join('%s/%s' % (p, pr) for pr, p in rest)))
        services = [first]
    if not gui:
        if len(ports) == 1:
            want = ports[0][0]
            if str(rule.get('destination_port') or '') != want:
                rule['destination_port'] = want
                notes.append('Destination port set to %s, as named in the request.' % want)
            if rule.get('protocol') not in PORT_PROTOS:
                rule['protocol'] = services[0][0] if len(services) == 1 else 'TCP'
                notes.append('Protocol set to %s so the port can be matched.' % rule['protocol'])
        elif not ports and len(services) == 1:
            proto, port = services[0]
            if str(rule.get('destination_port') or '') != port:
                rule['destination_port'] = port
                notes.append('Destination port set to %s, the standard port of the service named in the request.' % port)
            said = PROTO_TXT_RE.findall(text)
            if said:
                proto = 'TCP/UDP' if len(set(said)) > 1 else said[0].upper()
            if rule.get('protocol') != proto:
                rule['protocol'] = proto
                notes.append('Protocol set to %s for that service.' % proto)
        elif not ports and not services and ICMP_RE.search(text) and rule.get('protocol') not in ('ICMP', 'IPV6-ICMP'):
            rule['protocol'] = 'IPV6-ICMP' if rule.get('ipprotocol') == 'inet6' else 'ICMP'
            rule['source_port'] = rule['destination_port'] = ''
            notes.append('Protocol set to ICMP: the request is about ping.')
    if rule.get('protocol') in ('ICMP', 'IPV6-ICMP') and (rule.get('source_port') or rule.get('destination_port')):
        rule['source_port'] = rule['destination_port'] = ''
        notes.append('Ports cleared: ICMP has no ports.')
    if rule.get('protocol') in PORT_PROTOS and str(rule.get('source_port') or '') not in ('', 'any') \
            and str(rule.get('source_port')) == str(rule.get('destination_port') or ''):
        rule['source_port'] = ''
        notes.append('Source port cleared: the service port is the destination port.')

    if IPV6_RE.search(text) and rule.get('ipprotocol', 'inet') == 'inet':
        rule['ipprotocol'] = 'inet6'
        notes.append('IP version set to IPv6, as named in the request.')
    if rule.get('ipprotocol') == 'inet6' and rule.get('protocol') == 'ICMP':
        rule['protocol'] = 'IPV6-ICMP'
        notes.append('Protocol set to IPv6-ICMP for IPv6.')

    # interface networks named in the request ("the guest network", "the DMZ")
    wanlike = iface == 'wan' or 'wan' in str(ctx['interfaces'].get(iface, '')).lower()
    for key, m in _iface_mentions(text, ctx):
        role = _ip_role(text, m.start())
        if key == iface and role != 'destination' and not wanlike:
            src = str(rule.get('source_net') or 'any')
            if src != key and _is_broad(src, ctx):
                rule['source_net'] = key
                notes.append('Source set to the %s network: the request is about traffic from it.' % key)
        elif key != iface and role == 'destination' and str(rule.get('destination_net') or 'any') in ('', 'any') \
                and not FW_RE.search(text):
            rule['destination_net'] = key
            notes.append('Destination set to the %s network, as named in the request.' % key)

    # an alias named in the request replaces a different alias the model picked
    named = [a for a in sorted(ctx['aliases']) if re.search(r'\b' + re.escape(a.lower()) + r'\b', text)]
    if len(named) == 1:
        for f in ('source_net', 'destination_net'):
            v = str(rule.get(f) or '')
            if v in ctx['aliases'] and v != named[0] and v.lower() not in text:
                rule[f] = named[0]
                notes.append('%s set to the alias %s, as named in the request.' % (f.split('_')[0].capitalize(), named[0]))

    # "from <address> to <address>": the wording settles both sides
    fw = bool(FW_RE.search(text) or gui)
    explicit = {}
    for m in IP_TXT_RE.finditer(text):
        role = _ip_role(text, m.start())
        if role and role not in explicit:
            try:
                explicit[role] = _net(m.group(1), ctx, role)
            except RuleError:
                pass
    for role, v in explicit.items():
        cur = str(rule.get(role + '_net') or 'any')
        try:
            cur = _net(cur, ctx, role)
        except RuleError:
            pass
        if cur != v and (_is_broad(cur, ctx) or cur in explicit.values() or (cur.endswith('ip') and not fw)):
            rule[role + '_net'] = v
            notes.append('%s set to %s, the address named in the request.' % (role.capitalize(), v))

    for m in IP_TXT_RE.finditer(text):
        ip = m.group(1)
        try:
            norm = str(ipaddress.ip_network(ip, strict=False)) if '/' in ip else str(ipaddress.ip_address(ip))
        except ValueError:
            continue
        src, dst = str(rule.get('source_net') or 'any'), str(rule.get('destination_net') or 'any')
        if norm in (src, dst) or ip in (src, dst):
            continue
        role = _ip_role(text, m.start())
        if role is None:
            role = 'source' if _is_broad(src, ctx) else ('destination' if _is_broad(dst, ctx) else None)
        field = role + '_net' if role else None
        if field and _is_broad(str(rule.get(field) or 'any'), ctx):
            rule[field] = norm
            notes.append('%s set to %s, the address named in the request.' % (role.capitalize(), norm))

    # the same single address on both sides is never meant: the request named it once
    if rule.get('source_net') and rule.get('source_net') == rule.get('destination_net') \
            and _is_specific(str(rule.get('source_net'))) and str(rule.get('source_net')) not in ctx['interfaces']:
        rule['destination_net'] = 'any'
        notes.append('Destination set to any: the address named in the request is the source.')

    # "block the alias X from the LAN": traffic from that network to the alias
    for a in sorted(ctx['aliases']):
        m = re.search(r'\b(block|deny|stop)\s+(the\s+)?(alias\s+)?' + re.escape(a.lower()) + r'\s+from\s+(the\s+)?(\w+)', text)
        if m:
            key = next((k for k, d in ctx['interfaces'].items() if m.group(5) in (k.lower(), str(d).lower())), None)
            if key and (rule.get('source_net') == a or rule.get('destination_net') != a):
                rule['source_net'], rule['destination_net'] = key, a
                notes.append('Source set to the %s network and destination to the alias %s: the request blocks '
                             'access to %s from %s.' % (key, a, a, key))
            break

    # traffic from an interface's own network enters the firewall on that interface
    src_net = str(rule.get('source_net') or '')
    if src_net in ctx['interfaces'] and rule.get('interface') != src_net and rule.get('direction', 'in') == 'in' \
            and any(k == src_net for k, _m in _iface_mentions(text, ctx)):
        rule['interface'] = src_net
        notes.append('Interface set to %s: traffic from the %s network enters the firewall there.' % (src_net, src_net))

    # an internet address reaching an internal address enters on WAN
    try:
        src = ipaddress.ip_address(str(rule.get('source_net') or ''))
        dst = ipaddress.ip_address(str(rule.get('destination_net') or ''))
    except ValueError:
        src = dst = None
    wan = next((k for k, d in ctx['interfaces'].items() if k == 'wan' or 'wan' in str(d).lower()), None)
    if src is not None and not _internal(src) and _internal(dst) and wan and rule.get('interface') != wan \
            and not _iface_mentions(text, ctx):
        rule['interface'] = wan
        notes.append('Interface set to %s: traffic from an internet address to an internal address enters there.' % wan)

    _refine(text, rule, ctx, notes, gui or bool(FW_RE.search(text)))

    only = bool(ONLY_RE.search(text)) and rule.get('action') == 'pass'
    return rule, notes, only


INTERNET_DST_RE = re.compile(r'\b(to|reach|reaching|access|accessing|towards|browse|use)\s+(the\s+)?(internet|web|outside)\b')
INTERNET_SRC_RE = re.compile(r'\bfrom\s+(the\s+)?(internet|outside|wan)\b')
TO_RE = re.compile(r'\b(to|reach|reaching|access|accessing|towards|from reaching)\b')


VERB_RE = re.compile(r'^(please\s+)?(never\s+let|allow|permit|let|block|deny|drop|reject|stop|prevent|isolate)\b')


def _iface_is_origin(text, start):
    """An interface named in the request is where the traffic comes from only when it is the subject
    ("block the DMZ from ...") or when just a service/port/protocol stands between the verb and "from"
    ("block VNC from the guest VLAN"). In "block guests from lan" the LAN is what is protected."""
    v = VERB_RE.search(text)
    if not v:
        return False
    between = text[v.end():start].strip()
    if re.fullmatch(r'(the\s+)?', between + ' ') or between in ('', 'the'):
        return True                                  # the interface is the subject
    m = re.fullmatch(r'(.*?)\s*\bfrom(\s+the)?', between)
    if not m:
        return False
    what = m.group(1).strip()
    return what in ('', 'traffic', 'all traffic', 'everything', 'access', 'connections') or \
        bool(PORT_TXT_RE.search(what) or ICMP_RE.search(what) or any(re.search(pat, what) for pat, _p, _q in SERVICES))


def _refine(text, rule, ctx, notes, fw):
    """0.4.1: corrections for drafts of the larger model (Phi-3.5-mini) - each only where the wording is
    unambiguous (125 acceptance test, 11 of 103 requests)."""
    ifs = ctx['interfaces']
    wan = next((k for k, d in ifs.items() if k == 'wan' or 'wan' in str(d).lower()), None)
    internal_ifs = [k for k in ifs if k != wan]
    first_lan = 'lan' if 'lan' in ifs else (internal_ifs[0] if internal_ifs else None)

    # an interface named as the source ("from the guest VLAN", "block the DMZ from ...") is where the traffic enters
    for key, m in _iface_mentions(text, ctx):
        if key == wan or _ip_role(text, m.start()) != 'source' or not _iface_is_origin(text, m.start()):
            continue
        if rule.get('interface') != key:
            rule['interface'] = key
            notes.append('Interface set to %s: the traffic named in the request comes from that network.' % key)
        src = str(rule.get('source_net') or 'any')
        if src == key + 'ip' or (src in ('', 'any') and not fw):
            rule['source_net'] = key
            notes.append('Source set to the %s network.' % key)
        break

    # an interface's own firewall address as the source is not meant: its network is
    src = str(rule.get('source_net') or '')
    if src.endswith('ip') and src[:-2] in ifs and src[:-2] != wan:
        rule['source_net'] = src[:-2]
        notes.append('Source set to the %s network (not the firewall address on it).' % src[:-2])

    # named hosts stay single hosts: a network the model widened them to is narrowed back
    for m in IP_TXT_RE.finditer(text):
        try:
            host = ipaddress.ip_address(m.group(1))
        except ValueError:
            continue
        for f in ('source_net', 'destination_net'):
            v = str(rule.get(f) or '')
            if '/' in v:
                try:
                    net = ipaddress.ip_network(v, strict=False)
                except ValueError:
                    continue
                if host in net and net.prefixlen < host.max_prefixlen:
                    rule[f] = str(host)
                    notes.append('%s set to %s: the request names this host, not the network %s.' % (f.split('_')[0].capitalize(), host, v))

    # an alias named in the request: before "to/reach" it is the source, after it the destination
    named = [a for a in sorted(ctx['aliases']) if re.search(r'\b' + re.escape(a.lower()) + r'\b', text)]
    if len(named) == 1:
        a = named[0]
        pos = text.find(a.lower())
        to = TO_RE.search(text)
        f = 'source_net' if (to is None or pos < to.start()) else 'destination_net'
        if re.search(re.escape(a.lower()) + r'\s+from\b', text):
            f = 'destination_net'          # "block the alias X from the LAN": X is what is protected
        cur = str(rule.get(f) or 'any')
        if cur != a and (cur in ('', 'any') or cur in ifs or cur.endswith('ip')) and \
                not (f == 'destination_net' and fw):
            rule[f] = a
            notes.append('%s set to the alias %s, as named in the request.' % (f.split('_')[0].capitalize(), a))

    # "to the internet": anything outside, not the WAN network or address
    if INTERNET_DST_RE.search(text) and wan and str(rule.get('destination_net') or '') in (wan, wan + 'ip'):
        rule['destination_net'] = 'any'
        notes.append('Destination set to any: the internet is everything outside, not the WAN network.')

    # where the traffic enters: an internal source address on an internal interface; from the internet on WAN
    try:
        sip = ipaddress.ip_address(str(rule.get('source_net') or ''))
    except ValueError:
        sip = None
    named_if = [k for k, _m in _iface_mentions(text, ctx)]
    if sip is not None and _internal(sip) and rule.get('interface') == wan and first_lan and not named_if:
        rule['interface'] = first_lan
        notes.append('Interface set to %s: an internal source address enters the firewall on an internal interface.' % first_lan)
    elif sip is None and INTERNET_SRC_RE.search(text) and wan and rule.get('interface') != wan \
            and str(rule.get('source_net') or 'any') in ('', 'any') and not named_if:
        rule['interface'] = wan
        notes.append('Interface set to %s: traffic from the internet enters there.' % wan)

    # the firewall itself / its web GUI: the firewall address on the interface the traffic enters
    dst = str(rule.get('destination_net') or '')
    iface = rule.get('interface')
    if fw and iface in ifs and dst.endswith('ip') and dst != iface + 'ip':
        rule['destination_net'] = iface + 'ip'
        notes.append('Destination set to the firewall address on %s, where the traffic enters.' % iface)


def companion_block(rule, request):
    """For "allow X only": the block rule that goes BELOW the allow rule. It keeps the
    specific side of the allow rule open (any), so everything else is blocked."""
    text = ' '.join(str(request or '').lower().split())
    comp = dict(rule)
    comp['action'] = 'block'
    comp['log'] = True
    m = ONLY_RE.search(text)
    # the specific side nearest to the word "only" is what "only" restricts
    side = None
    if m:
        best = None
        for ipm in IP_TXT_RE.finditer(text):
            ip = ipm.group(1)
            for f in ('source_net', 'destination_net'):
                if ip == rule.get(f) or (ip + '/32') == rule.get(f) or ip == str(rule.get(f)).split('/')[0]:
                    d = abs(ipm.start() - m.start())
                    if best is None or d < best[0]:
                        best = (d, f)
        side = best[1] if best else None
    if side is None:
        side = 'destination_net' if _is_specific(rule['destination_net']) else (
            'source_net' if _is_specific(rule['source_net']) else None)
    if side is None:
        return None
    comp[side] = rule['interface'] if side == 'source_net' else 'any'
    if comp[side] == rule[side]:
        return None
    comp['description'] = ('block the rest: ' + rule.get('description', ''))[:60]
    return comp
