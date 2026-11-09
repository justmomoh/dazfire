##! Dazfire additions, loaded from local.zeek

# JSON logs: one object per line, easy and safe to parse
@load policy/tuning/json-logs
# Record source/destination MAC addresses in conn.log (device correlation)
@load policy/protocols/conn/mac-logging
# Community ID: the same flow hash Suricata uses, so alerts join to connections
@load policy/protocols/conn/community-id-logging

# VM NICs offload checksums; don't discard packets with "bad" checksums
redef ignore_checksums = T;
