from __future__ import annotations

import re
import textwrap
from typing import Dict, Optional, Tuple

from .rules_catalog import RULES
from .severity import CATEGORIES, PRODUCTS

_TPL_HAPROXY = """# OHaproxyX hardened baseline — HAProxy 3.0 LTS / 3.2 LTS
# Review every value; paths assume /etc/haproxy. Secrets come from the environment.
global
    log /dev/log local0
    log /dev/log local1 notice
    chroot /var/lib/haproxy
    user haproxy
    group haproxy
    master-worker
    maxconn 20000
    stats socket /run/haproxy/admin.sock mode 600 level admin user haproxy group haproxy
    stats timeout 30s
    crt-base /etc/haproxy/certs
    ca-base /etc/haproxy/ca
    # Mozilla "intermediate" profile
    ssl-default-bind-ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
    ssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
    ssl-default-bind-options prefer-client-ciphers ssl-min-ver TLSv1.2 no-tls-tickets
    ssl-default-server-ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
    ssl-default-server-options ssl-min-ver TLSv1.2 no-tls-tickets
    tune.ssl.default-dh-param 2048

defaults
    mode http
    log global
    option httplog
    option dontlognull
    option forwardfor except 127.0.0.0/8
    option http-restrict-req-hdr-names reject
    timeout connect 5s
    timeout client 30s
    timeout server 30s
    timeout http-request 10s
    timeout http-keep-alive 2s
    timeout queue 30s
    timeout tunnel 1h
    maxconn 10000
    http-response del-header Server
    http-response del-header X-Powered-By
    http-response set-header Strict-Transport-Security "max-age=63072000; includeSubDomains"

frontend fe_https
    bind :443 ssl crt site.pem alpn h2,http/1.1
    bind :80
    http-request redirect scheme https code 301 unless { ssl_fc }
    stick-table type ip size 1m expire 10m store http_req_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 200 }
    http-request deny deny_status 413 if { req.body_size gt 10485760 }
    http-request set-header X-Forwarded-Proto https if { ssl_fc }
    use_backend %[req.hdr(host),lower,map(/etc/haproxy/maps/hosts.map,be_app)]
    default_backend be_app

backend be_app
    balance roundrobin
    option httpchk GET /healthz
    default-server ssl verify required ca-file internal-ca.pem verifyhost app.internal check
    server app1 10.0.1.11:8443
    server app2 10.0.1.12:8443

listen stats
    bind 127.0.0.1:8404 ssl crt mgmt.pem
    stats enable
    stats uri /_lb-stats-7f3a
    stats realm Restricted
    stats auth ops:${STATS_PASSWORD}
    stats hide-version
    stats refresh 30s
    http-request deny unless { src 127.0.0.1 10.0.0.0/8 }

userlist ops
    user admin password $6$rounds=656000$Qx9demoSalt$Y3rk0mJcP8sO9yJxH5tZ2wq4n1vLkU7eF3gA6bD0cRzW8iT2pNsM5hKoXyE1aVuG9jCf4lB7dQmS3rP6tZw

peers lbpeers
    bind 10.0.0.1:10000 ssl crt site.pem ca-file internal-ca.pem verify required
    server lb1
    server lb2 10.0.0.2:10000 ssl verify required ca-file internal-ca.pem

resolvers internal
    nameserver ns1 10.0.0.53:53
    accepted_payload_size 8192
    hold valid 10s
"""

_TPL_DATAPLANE = """# OHaproxyX hardened baseline — HAProxy Data Plane API (dataplaneapi.yml, v3 layout)
# File mode 0600 root:root. Password is a SHA-512 crypt hash (mkpasswd -m sha-512).
dataplaneapi:
  host: 127.0.0.1
  port: 5555
  scheme:
    - https
  tls:
    tls_certificate: /etc/haproxy/certs/dpapi.pem
    tls_key: /etc/haproxy/certs/dpapi.key
  transaction:
    transaction_dir: /var/lib/dataplaneapi/transactions
  user:
    - name: dpapi-admin
      insecure: false
      password: $6$rounds=656000$dpDemoSalt$k2Jf8Qn5Lz1Xc7Vb3Nm9As4Df6Gh0Jk2Lq8Wz5Ex1Rc7Tv3Yb9Un4Im6Op0Pa2Sd8Fg4Hj1Kl7Zx3Cv5Bn9Mq
haproxy:
  config_file: /etc/haproxy/haproxy.cfg
  haproxy_bin: /usr/sbin/haproxy
  reload:
    reload_cmd: systemctl reload haproxy
    restart_cmd: systemctl restart haproxy
"""

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "haproxy": ("haproxy.cfg — hardened HAProxy baseline", _TPL_HAPROXY),
    "dataplane": ("dataplaneapi.yml — hardened Data Plane API", _TPL_DATAPLANE),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in ("haproxy", "dataplane"))

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OHX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  product     : " + PRODUCTS.get(r["product"], r["product"]),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
