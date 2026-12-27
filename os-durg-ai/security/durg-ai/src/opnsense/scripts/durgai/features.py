"""
Copyright (C) 2026 DURG Networks
All rights reserved. BSD 2-Clause.

Per-host feature vectors for the trained anomaly scorer (phase 2).

This module is shared by the firewall (anomaly.py) and by the offline
training tool (tools/train-anomaly.py), so the features a model is trained
on are computed exactly as they are scored. Changing FEATURES or vector()
means retraining: the scorer pack records the feature list and the firewall
refuses a pack whose list differs.

One vector = one internal host over one anomaly run (the configured
interval). Train on data collected with the SAME interval.

Version 2 adds time of day and weekday, so the same traffic can be normal at
11:00 on a Tuesday and unusual at 03:00 on a Sunday.
"""

import datetime
import math

FEATURES_VERSION = 2
FEATURES = (
    'flows',             # log1p(flows started by the host)
    'dsts',              # log1p(distinct destination addresses)
    'dports',            # log1p(distinct destination ports)
    'bytes_out',         # log1p(bytes sent)
    'bytes_in',          # log1p(bytes received)
    'out_ratio',         # bytes_out / (bytes_out + bytes_in)
    'ext_dsts',          # log1p(distinct external destinations)
    'dns_queries',       # log1p(DNS queries)
    'dns_unique_ratio',  # distinct names / queries
    'dns_avg_len',       # mean query name length / 100
    'new_ja4',           # TLS client fingerprints never seen before (this run)
    'beacon_pairs',      # destinations with regular (beacon-like) timing
    'hour_sin',          # time of day (local), as a point on a circle
    'hour_cos',
    'weekend',           # 1 on Saturday and Sunday
)


class HostStats:
    __slots__ = ('flows', 'dsts', 'dports', 'bytes_out', 'bytes_in', 'ext_dsts',
                 'dns_queries', 'dns_names', 'dns_len', 'new_ja4', 'beacon_pairs')

    def __init__(self):
        self.flows = 0
        self.dsts = set()
        self.dports = set()
        self.bytes_out = 0
        self.bytes_in = 0
        self.ext_dsts = set()
        self.dns_queries = 0
        self.dns_names = set()
        self.dns_len = 0
        self.new_ja4 = 0
        self.beacon_pairs = 0

    def add_flow(self, dst, dport, bytes_out, bytes_in, external):
        self.flows += 1
        if len(self.dsts) < 100000:
            self.dsts.add(dst)
        self.dports.add(dport)
        self.bytes_out += max(0, bytes_out)
        self.bytes_in += max(0, bytes_in)
        if external and len(self.ext_dsts) < 100000:
            self.ext_dsts.add(dst)

    def add_dns(self, name):
        self.dns_queries += 1
        self.dns_len += len(name)
        if len(self.dns_names) < 100000:
            self.dns_names.add(name)


def time_features(t):
    lt = datetime.datetime.fromtimestamp(t)
    h = lt.hour + lt.minute / 60.0
    return [math.sin(2 * math.pi * h / 24), math.cos(2 * math.pi * h / 24), 1.0 if lt.weekday() >= 5 else 0.0]


def vector(s, t):
    total = s.bytes_out + s.bytes_in
    return [
        math.log1p(s.flows),
        math.log1p(len(s.dsts)),
        math.log1p(len(s.dports)),
        math.log1p(s.bytes_out),
        math.log1p(s.bytes_in),
        (s.bytes_out / total) if total else 0.0,
        math.log1p(len(s.ext_dsts)),
        math.log1p(s.dns_queries),
        (len(s.dns_names) / s.dns_queries) if s.dns_queries else 0.0,
        (s.dns_len / s.dns_queries / 100.0) if s.dns_queries else 0.0,
        float(s.new_ja4),
        float(s.beacon_pairs),
    ] + time_features(t)
