from __future__ import annotations

from typing import Dict, Tuple

def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str, prod: str = "haproxy") -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix,
                 "product": prod}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── Stats page ──────────────────────────────────────────────
    _rule('OHX-001', 'stats', 'critical', 'Stats page enabled without authentication', 'CWE-306', 'T1592',
          '"stats enable" (or "stats uri") is active in a proxy that has no "stats auth" and no'
          ' "stats http-request auth". Anyone reaching the listener sees every frontend, backend, server'
          ' address, health state and traffic counter — a free internal network map.',
          'Add "stats auth <user>:<long-random-password>" (or "stats http-request auth unless <acl>"), bind'
          ' the stats listener to 127.0.0.1 or a management VLAN and restrict it with an ACL.'),
    _rule('OHX-002', 'stats', 'high', 'Stats page uses default or weak credentials', 'CWE-521', 'T1110.001',
          '"stats auth" carries a well-known default (admin:admin, haproxy:haproxy, stats:stats, ...) or a'
          ' password shorter than the configured minimum. Stats credentials travel in HTTP Basic auth and are'
          ' a frequent brute-force target.',
          'Generate a long random password (openssl rand -base64 24) and keep it in a root-only include or'
          ' environment variable ("stats auth admin:${STATS_PASS}").'),
    _rule('OHX-003', 'stats', 'high', 'Stats page bound to all interfaces', 'CWE-1327', 'T1046',
          'The proxy that serves the stats page binds 0.0.0.0, :: or "*:port". The statistics UI is'
          ' therefore reachable from every network the host is attached to, including the Internet edge.',
          'Bind the stats listener to 127.0.0.1 / a management address ("bind 127.0.0.1:8404") and add'
          ' "http-request deny unless { src 10.0.0.0/8 }".'),
    _rule('OHX-004', 'stats', 'high', 'Stats admin mode enabled unconditionally', 'CWE-284', 'T1489',
          '"stats admin if TRUE" (or "stats admin" with an always-true ACL) lets any authenticated — or, without'
          ' auth, any — visitor drain, disable or put servers in maintenance, i.e. take the service down.',
          'Remove "stats admin" or scope it to a strict ACL ("stats admin if { src 10.10.0.5 } LOCALHOST") and'
          ' use the runtime socket for operations instead.'),
    _rule('OHX-005', 'stats', 'medium', 'Stats page served over plaintext HTTP', 'CWE-319', 'T1040',
          'The stats listener has no "ssl crt" on its bind line, so Basic-auth credentials and topology data'
          ' cross the network in clear text.',
          'Serve stats over TLS ("bind 127.0.0.1:8404 ssl crt /etc/haproxy/certs/mgmt.pem") or keep it'
          ' strictly on loopback behind an SSH tunnel.'),
    _rule('OHX-006', 'stats', 'low', 'Stats page discloses legends / node / description', 'CWE-200', 'T1592',
          '"stats show-legends", "stats show-node" or "stats show-desc" add hostnames, PIDs, process'
          ' names and server addresses to the page.',
          'Drop show-legends / show-node / show-desc unless operators genuinely need them.'),
    _rule('OHX-007', 'stats', 'low', 'Stats page uses the default URI', 'CWE-200', 'T1595.003',
          'No "stats uri" (default "/haproxy?stats") or a widely scanned value (/stats, /haproxy-status)'
          ' is used, making the page trivial to find by mass scanners.',
          'Use a non-guessable path ("stats uri /_lb-<random>") in addition to authentication and ACLs.'),
    _rule('OHX-008', 'stats', 'medium', 'Stats enabled in a defaults section', 'CWE-1188', 'T1592',
          '"stats enable" in a defaults section is inherited by every following frontend / listen, exposing'
          ' the statistics page on all public listeners — including the production 80/443 entry points.',
          'Remove stats from defaults and enable it only in one dedicated, loopback-bound "listen stats".'),
    _rule('OHX-009', 'stats', 'low', 'Stats page reveals the HAProxy version', 'CWE-497', 'T1592.002',
          'The stats page shows the exact HAProxy version and release date unless "stats hide-version" is'
          ' set, helping attackers select version-specific exploits.',
          'Add "stats hide-version" to the stats proxy.'),
    # ── Runtime API / stats socket ─────────────────────────────
    _rule('OHX-010', 'socket', 'critical', 'Stats socket is world-writable (mode 666/777)', 'CWE-732', 'T1068',
          'A UNIX "stats socket" declared with "mode 666" (or any o+w mode) lets every local user — including'
          ' a compromised web application — talk to the Runtime API: change server weights, disable servers,'
          ' read TLS session keys ("show tls-keys") or, at level admin, rewrite maps and ACLs live.',
          'Use "stats socket /run/haproxy/admin.sock mode 600 level admin user haproxy" (or mode 660 with a'
          ' dedicated ops group). Never grant o+w.'),
    _rule('OHX-011', 'socket', 'high', 'Runtime API exposed over TCP', 'CWE-306', 'T1133',
          'The stats socket listens on an IP address (ipv4@ / ipv6@ / host:port). The Runtime API has no'
          ' authentication of its own; any host that can reach the port gets the configured level.',
          'Use a UNIX socket with strict mode/user, or bind TCP to 127.0.0.1 only and set "level user" or'
          ' "level operator"; use the master CLI over SSH for remote operations.'),
    _rule('OHX-012', 'socket', 'critical', 'Runtime API with level admin bound to all interfaces', 'CWE-306', 'T1190',
          'A TCP stats socket on 0.0.0.0 / :: / * with "level admin" (or the default for TCP when unspecified'
          ' in older releases) gives unauthenticated remote control of the load balancer: disable backends,'
          ' rewrite ACL/map files, dump TLS ticket keys, shut down sessions.',
          'Remove the TCP socket or bind it to 127.0.0.1 and lower it to "level operator"; prefer a UNIX socket'
          ' with mode 600.'),
    _rule('OHX-013', 'socket', 'medium', 'Admin socket without explicit mode / owner', 'CWE-276', 'T1068',
          'A UNIX stats socket at level admin has no "mode" / "user" / "group". Its permissions then depend on'
          ' the umask of the starting process and frequently end up 0755 or group-accessible.',
          'Always pin "mode 600 user haproxy group haproxy" (or 660 with a dedicated admin group).'),
    _rule('OHX-014', 'socket', 'low', 'Stats socket hands out listener file descriptors', 'CWE-668', 'T1068',
          '"expose-fd listeners" allows a client of the socket to retrieve the listening sockets. It is'
          ' needed for seamless reloads but widens the privilege of whoever can reach the socket.',
          'Keep "expose-fd listeners" only on a mode 600 admin socket used by the reload tooling.'),
    _rule('OHX-015', 'socket', 'medium', 'Stats socket placed in a world-writable directory', 'CWE-377', 'T1574',
          'The socket path lives in /tmp, /var/tmp or /dev/shm. Any local user can pre-create or replace the'
          ' path, hijacking operator commands or denying the reload.',
          'Use a dedicated runtime directory such as /run/haproxy owned by root:haproxy with mode 0750.'),
    _rule('OHX-016', 'socket', 'medium', 'Stats socket default level admin on master-worker CLI', 'CWE-250', 'T1068',
          'The socket explicitly grants "level admin" while also being group-accessible (mode 660/670) to a'
          ' broad group (users, staff, adm, wheel, www-data).',
          'Restrict the socket group to a dedicated "haproxy-admin" group or use mode 600.'),
    # ── TLS (bind) ──────────────────────────────────────────────
    _rule('OHX-020', 'tls', 'high', 'Legacy SSL/TLS versions not disabled globally', 'CWE-327', 'T1557',
          'The global section has no "ssl-default-bind-options" containing no-sslv3 no-tlsv10 no-tlsv11 and'
          ' no "ssl-min-ver TLSv1.2". Before HAProxy 2.2, TLS 1.0/1.1 stay negotiable on every "bind ... ssl"'
          ' listener; later versions default to TLSv1.2, but the setting documents the intent.',
          'Set "ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets" in global (or the explicit'
          ' "no-sslv3 no-tlsv10 no-tlsv11" triplet on HAProxy < 1.8).'),
    _rule('OHX-021', 'tls', 'high', 'Minimum TLS version below TLSv1.2', 'CWE-326', 'T1557',
          '"ssl-min-ver" is set to SSLv3, TLSv1.0 or TLSv1.1 (globally or on a bind line), or "force-tlsv10" /'
          ' "force-tlsv11" / "force-sslv3" is used, enabling POODLE/BEAST-class downgrades.',
          'Use "ssl-min-ver TLSv1.2" (TLSv1.3 where all clients support it).'),
    _rule('OHX-022', 'tls', 'high', 'Weak TLS cipher list', 'CWE-327', 'T1557',
          '"ssl-default-bind-ciphers" or a bind "ciphers" value enables NULL, EXPORT, anonymous, RC4, DES/3DES,'
          ' MD5 or "ALL"/"DEFAULT"-style lists that include them.',
          'Use the Mozilla "intermediate" list, e.g. ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:'
          'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:'
          'ECDHE-RSA-CHACHA20-POLY1305.'),
    _rule('OHX-023', 'tls', 'low', 'No explicit TLS cipher policy', 'CWE-1188', 'T1557',
          'TLS listeners exist but neither "ssl-default-bind-ciphers" nor per-bind "ciphers" is set; the'
          ' OpenSSL library default (which can include CBC/RSA-kex suites) applies.',
          'Pin "ssl-default-bind-ciphers" and "ssl-default-bind-ciphersuites" in global.'),
    _rule('OHX-024', 'tls', 'medium', 'Weak TLS max/min combination on bind line', 'CWE-327', 'T1557',
          'A bind line sets "ssl-max-ver" at or below TLSv1.1 or re-enables a disabled protocol, overriding'
          ' the global policy for that listener.',
          'Remove per-bind protocol overrides or align them with "ssl-min-ver TLSv1.2".'),
    _rule('OHX-025', 'tls', 'medium', 'tune.ssl.default-dh-param below 2048 bits', 'CWE-326', 'T1557',
          'Diffie-Hellman parameters smaller than 2048 bits are vulnerable to Logjam-style precomputation.',
          'Set "tune.ssl.default-dh-param 2048" (or larger) or, better, drop DHE suites entirely and use ECDHE.'),
    _rule('OHX-026', 'tls', 'low', 'HTTPS listener without ALPN', 'CWE-1188', '',
          'A "bind :443 ssl" line in HTTP mode has no "alpn" — clients fall back to HTTP/1.1 only and'
          ' some TLS hardening scanners flag the missing negotiation.',
          'Add "alpn h2,http/1.1" to TLS bind lines.'),
    _rule('OHX-027', 'tls', 'low', 'HTTPS frontend does not send HSTS', 'CWE-319', 'T1557',
          'No "http-response set-header Strict-Transport-Security" in the TLS-terminating frontend (or its'
          ' backends). Users can be SSL-stripped on first contact.',
          'Add: http-response set-header Strict-Transport-Security "max-age=63072000; includeSubDomains"'),
    _rule('OHX-028', 'tls', 'low', 'HSTS max-age too short', 'CWE-319', 'T1557',
          'Strict-Transport-Security is set with a max-age below the configured minimum (default 180 days).',
          'Use max-age=31536000 or more.'),
    _rule('OHX-029', 'tls', 'medium', 'Weak TLS policy towards backend servers', 'CWE-327', 'T1557',
          '"ssl-default-server-options" / "ssl-default-server-ciphers" or a server line permits TLS < 1.2 or'
          ' weak ciphers for re-encrypted backend traffic.',
          'Set "ssl-default-server-options ssl-min-ver TLSv1.2" and a modern server cipher list.'),
    _rule('OHX-030', 'tls', 'low', 'Plain HTTP listener without HTTPS redirect', 'CWE-319', 'T1557',
          'A frontend binds port 80 in HTTP mode alongside TLS listeners but has no "redirect scheme https" /'
          ' "http-request redirect scheme https" — clients stay on clear text.',
          'Add "http-request redirect scheme https code 301 unless { ssl_fc }".'),
    _rule('OHX-031', 'backend', 'high', 'Backend TLS certificate verification disabled', 'CWE-295', 'T1557',
          'A "server ... ssl verify none" (or default-server equivalent) encrypts traffic to the backend but'
          ' accepts any certificate — an attacker on the internal path can impersonate the server.',
          'Use "ssl verify required ca-file /etc/haproxy/ca/internal.pem sni req.hdr(host)" and "verifyhost".'),
    _rule('OHX-032', 'backend', 'high', 'ssl-server-verify none set globally', 'CWE-295', 'T1557',
          'The global "ssl-server-verify none" disables certificate validation for every TLS server line,'
          ' overriding per-server "verify required".',
          'Remove "ssl-server-verify none" (default is required) and fix the CA chain instead.'),
    _rule('OHX-033', 'backend', 'low', 'Backend TLS verification without hostname check', 'CWE-297', 'T1557',
          'The server verifies the chain ("verify required") but has neither "verifyhost" nor "sni": any'
          ' certificate signed by the CA is accepted for any backend.',
          'Add "verifyhost <expected-name>" or "sni str(<name>)" to the server line.'),
    _rule('OHX-034', 'backend', 'info', 'Backend traffic to remote server in clear text', 'CWE-319', 'T1040',
          'A server on a non-loopback address is contacted without "ssl". This is common on trusted LANs but'
          ' means credentials and session cookies cross the internal network unencrypted.',
          'Consider "ssl verify required ca-file ..." for backends outside the host or across zones.'),
    _rule('OHX-035', 'tls', 'high', 'Client certificate errors ignored', 'CWE-295', 'T1556',
          'A bind line uses "crt-ignore-err all" / "ca-ignore-err all" or "verify optional" without checking'
          ' ssl_c_verify, effectively accepting any client certificate for mTLS-protected services.',
          'Remove the ignore-err directives and enforce "verify required" (or test ssl_c_verify in ACLs).'),
    _rule('OHX-036', 'tls', 'info', 'TLS session tickets enabled', 'CWE-324', '',
          '"no-tls-tickets" is not set; ticket keys rotate only on reload, weakening forward secrecy for'
          ' long-running processes.',
          'Add "no-tls-tickets" to ssl-default-bind-options, or rotate keys via "tls-ticket-keys".'),
    # ── HTTP hardening ─────────────────────────────────────────
    _rule('OHX-040', 'http', 'medium', 'No header-name restriction against request smuggling', 'CWE-444', 'T1190',
          'HTTP-mode proxies lack "option http-restrict-req-hdr-names delete|reject" (HAProxy 2.6+). Header'
          ' names with "_" or other non-alphanumerics are forwarded and can be interpreted differently by'
          ' backends (CL/TE confusion, header injection, auth bypass via X_Forwarded_For).',
          'Add "option http-restrict-req-hdr-names reject" (or "delete") to defaults, and keep HAProxy current'
          ' for parser smuggling fixes.'),
    _rule('OHX-041', 'http', 'info', 'option forwardfor missing in HTTP proxy', 'CWE-778', '',
          'HTTP traffic is proxied but no "option forwardfor" is configured, so backends log the load'
          ' balancer IP instead of the client, hampering incident response.',
          'Add "option forwardfor" (with "except 127.0.0.0/8" where relevant) in defaults or the backend.'),
    _rule('OHX-042', 'http', 'info', 'Backend Server header not removed', 'CWE-200', 'T1592.002',
          'No "http-response del-header Server" (nor X-Powered-By): backend product banners and versions'
          ' leak to clients.',
          'Add "http-response del-header Server" and "http-response del-header X-Powered-By".'),
    _rule('OHX-043', 'logging', 'high', 'Authorization header captured into logs', 'CWE-532', 'T1552',
          '"capture request header Authorization" (or Proxy-Authorization) writes Basic credentials and'
          ' bearer tokens into every log line — log pipelines then hold live secrets.',
          'Remove the capture; log a hash or presence flag instead ("http-request capture req.hdr(Authorization),'
          'length").'),
    _rule('OHX-044', 'logging', 'medium', 'Session cookie or API key captured into logs', 'CWE-532', 'T1539',
          '"capture request header Cookie" / "capture response header Set-Cookie" / X-Api-Key / X-Auth-Token'
          ' records session identifiers that allow session hijacking from logs.',
          'Capture only the specific non-sensitive cookie needed ("capture cookie SERVERID len 32").'),
    _rule('OHX-045', 'http', 'medium', 'Lax HTTP request parsing enabled', 'CWE-444', 'T1190',
          '"option accept-invalid-http-request" / "option accept-unsafe-violations-in-http-request" disables'
          ' strict RFC parsing, re-opening request smuggling and header-injection vectors.',
          'Remove the option; fix the misbehaving client instead.'),
    _rule('OHX-046', 'http', 'low', 'Lax HTTP response parsing enabled', 'CWE-444', 'T1190',
          '"option accept-invalid-http-response" / accept-unsafe-violations-in-http-response tolerates'
          ' malformed backend responses (response splitting / desync).',
          'Remove the option and fix the backend.'),
    _rule('OHX-047', 'http', 'info', 'option http-server-close present (not a security issue)', '', '',
          '"option http-server-close" only changes connection reuse behaviour. It is reported for'
          ' completeness and deliberately not scored.', '—'),
    _rule('OHX-048', 'http', 'medium', 'Legacy (non-HTX) HTTP engine forced', 'CWE-444', 'T1190',
          '"no option http-use-htx" switches HAProxy 1.9/2.0 to the legacy HTTP engine, which has known'
          ' smuggling weaknesses and is removed in 2.1+.',
          'Remove "no option http-use-htx" and upgrade.'),
    _rule('OHX-049', 'http', 'medium', 'Client-supplied X-Forwarded-For trusted', 'CWE-348', 'T1036',
          '"option forwardfor if-none" keeps a client-provided X-Forwarded-For header, letting attackers spoof'
          ' their source IP towards IP-based ACLs, rate limits and audit logs in the backend.',
          'Use plain "option forwardfor" (HAProxy appends) and/or "http-request del-header X-Forwarded-For"'
          ' at the edge.'),
    _rule('OHX-050', 'http', 'low', 'No request body size limit', 'CWE-770', 'T1499',
          'HTTP frontends have no "http-request deny if { req.body_size gt N }" nor "tune.http.maxhdr"/'
          'bufsize constraint; large uploads go straight to backends.',
          'Add a body-size deny rule sized to the application.'),
    _rule('OHX-051', 'http', 'medium', 'Basic authentication over plaintext HTTP', 'CWE-523', 'T1040',
          '"http-request auth" protects a frontend that has no TLS bind; credentials cross the network in'
          ' Base64.', 'Only request Basic auth on TLS listeners (redirect to HTTPS first).'),
    # ── Timeouts ───────────────────────────────────────────────
    _rule('OHX-055', 'timeouts', 'high', 'timeout client missing', 'CWE-400', 'T1499.002',
          'Without "timeout client" HAProxy waits forever on idle client connections (warning at startup);'
          ' a few hundred slow clients exhaust maxconn (slowloris).',
          'Set "timeout client 30s" in defaults.'),
    _rule('OHX-056', 'timeouts', 'high', 'timeout server missing', 'CWE-400', 'T1499.002',
          'Without "timeout server" stalled backends keep connections open indefinitely, letting a slow or'
          ' hostile upstream pin all slots.', 'Set "timeout server 30s" in defaults.'),
    _rule('OHX-057', 'timeouts', 'medium', 'timeout http-request missing (slowloris)', 'CWE-400', 'T1499.002',
          'No "timeout http-request": a client may trickle request headers byte by byte, bounded only by'
          ' timeout client. This is the classic slowloris vector.',
          'Set "timeout http-request 10s" (and "timeout http-keep-alive 2s").'),
    _rule('OHX-058', 'timeouts', 'medium', 'timeout connect missing', 'CWE-400', 'T1499',
          'No "timeout connect": SYNs to dead servers hang, queues grow and the proxy degrades under failure.',
          'Set "timeout connect 5s".'),
    _rule('OHX-059', 'timeouts', 'low', 'timeout http-keep-alive missing', 'CWE-400', 'T1499.002',
          'Idle keep-alive connections fall back to timeout http-request / client and stay open longer than'
          ' needed.', 'Set "timeout http-keep-alive 2s".'),
    _rule('OHX-060', 'timeouts', 'medium', 'Excessively long timeout', 'CWE-400', 'T1499',
          'A client / server / http-request timeout exceeds the configured maximum (default 1 hour), which in'
          ' practice re-enables connection-exhaustion attacks.',
          'Keep request/idle timeouts in seconds; use "timeout tunnel" only for WebSocket backends.'),
    _rule('OHX-061', 'timeouts', 'info', 'timeout queue not set', 'CWE-400', '',
          'Requests waiting for a server slot use timeout connect as queue time; explicit "timeout queue" gives'
          ' predictable failure under load.', 'Set "timeout queue 30s".'),
    # ── Limits ──────────────────────────────────────────────────
    _rule('OHX-065', 'limits', 'medium', 'Global maxconn unlimited / not set', 'CWE-770', 'T1499',
          'No global "maxconn": the limit is derived from ulimit -n and may be enormous, letting floods exhaust'
          ' memory and file descriptors instead of queueing cleanly.',
          'Set "maxconn" in global sized to RAM (≈ 1 conn per 17-33 KB of buffer).'),
    _rule('OHX-066', 'limits', 'low', 'Frontend without maxconn', 'CWE-770', 'T1499',
          'A public frontend has no "maxconn" (in itself or defaults); one listener can consume every global slot'
          ' and starve the others (including stats / health checks).',
          'Set per-frontend "maxconn" below the global value.'),
    _rule('OHX-067', 'limits', 'info', 'No rate limiting / stick-table abuse protection', 'CWE-799', 'T1110',
          'No "stick-table", "track-sc", "rate-limit sessions" or "sc_http_req_rate" rule exists. Credential'
          ' stuffing and scraping are not throttled at the edge.',
          'Add e.g. "stick-table type ip size 1m expire 10m store http_req_rate(10s)", "http-request'
          ' track-sc0 src", "http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }".'),
    _rule('OHX-068', 'limits', 'low', 'maxconn set to an implausibly high value', 'CWE-770', 'T1499',
          'maxconn above 1,000,000 effectively disables the limit on typical hosts.', 'Size maxconn to RAM.'),
    # ── Logging ─────────────────────────────────────────────────
    _rule('OHX-070', 'logging', 'medium', 'No log target configured', 'CWE-778', 'T1562.006',
          'The global section has no "log" directive; proxies with "log global" therefore log nothing.'
          ' Attacks, errors and abuse leave no trace.',
          'Add "log /dev/log local0" (or a remote syslog / ring) in global and "log global" in defaults.'),
    _rule('OHX-071', 'logging', 'low', 'Proxy without httplog / tcplog format', 'CWE-778', '',
          'A frontend has no "option httplog" / "option tcplog" / "log-format"; only minimal connection info'
          ' is logged.', 'Add "option httplog" (HTTP) or "option tcplog" (TCP).'),
    _rule('OHX-072', 'logging', 'low', 'Proxy does not inherit logging', 'CWE-778', '',
          'A frontend / listen has neither "log global" nor its own "log" line (and defaults has none).',
          'Add "log global" to defaults.'),
    _rule('OHX-073', 'logging', 'info', 'Logs shipped over plain UDP syslog', 'CWE-319', '',
          'A remote syslog target is UDP; log lines (with captured headers) cross the network unencrypted'
          ' and may be lost.', 'Use a local socket + rsyslog/TLS forwarding or a "ring" with TCP.'),
    # ── Privileges ─────────────────────────────────────────────
    _rule('OHX-075', 'privilege', 'high', 'HAProxy runs as root', 'CWE-250', 'T1068',
          '"user root" / "uid 0" (or "group root" / "gid 0") keeps full privileges after binding ports. Any'
          ' parser bug becomes full host compromise.',
          'Use "user haproxy" and "group haproxy" (a dedicated unprivileged account).'),
    _rule('OHX-076', 'privilege', 'high', 'daemon without user/group drop', 'CWE-250', 'T1068',
          '"daemon" (or master-worker) is enabled but no "user"/"uid" is set: when started by root via init,'
          ' all workers keep root privileges.', 'Add "user haproxy" and "group haproxy" to global.'),
    _rule('OHX-077', 'privilege', 'medium', 'No chroot jail', 'CWE-653', 'T1083',
          'The global section has no "chroot"; after compromise the worker can read the whole filesystem.',
          'Add "chroot /var/lib/haproxy" (empty, root-owned, not writable by haproxy).'),
    _rule('OHX-078', 'privilege', 'medium', 'chroot to / or a writable directory', 'CWE-653', 'T1083',
          'The chroot target is "/" (no isolation) or a world-writable directory such as /tmp.',
          'Use an empty root-owned directory (e.g. /var/lib/haproxy, mode 0755).'),
    _rule('OHX-079', 'privilege', 'high', 'External checks / fork enabled', 'CWE-78', 'T1059.004',
          '"external-check" with "insecure-fork-wanted" lets HAProxy spawn shell commands; combined with'
          ' writable scripts or Runtime API access this is a command-execution path.',
          'Prefer native "option httpchk" / "tcp-check"; if unavoidable, keep the command root-owned and'
          ' the socket mode 600.'),
    _rule('OHX-080', 'privilege', 'high', 'insecure-setuid-wanted enabled', 'CWE-250', 'T1548.001',
          '"insecure-setuid-wanted" lets Lua / external code execute setuid binaries from the worker.',
          'Remove "insecure-setuid-wanted".'),
    _rule('OHX-081', 'privilege', 'medium', 'Lua script loaded from writable path', 'CWE-732', 'T1574',
          'A "lua-load" / "lua-prepend-path" target is group/world-writable; whoever can edit it runs code'
          ' inside HAProxy on next reload.', 'chown root:root and chmod 0644 Lua files and their directory.'),
    # ── Userlists & secrets ───────────────────────────────────
    _rule('OHX-085', 'auth', 'high', 'Userlist with insecure-password', 'CWE-256', 'T1552.001',
          'A "userlist" contains "user ... insecure-password": the credential is stored in clear text in'
          ' haproxy.cfg and every backup / config-management copy of it.',
          'Use "password <crypt-hash>" generated with mkpasswd -m sha-512 (or yescrypt).'),
    _rule('OHX-086', 'auth', 'medium', 'Userlist password uses weak hash', 'CWE-916', 'T1110.002',
          'The userlist "password" hash is DES-crypt or MD5-crypt ($1$), crackable in minutes.',
          'Regenerate with SHA-512-crypt ($6$) or yescrypt ($y$).'),
    _rule('OHX-087', 'auth', 'medium', 'Configuration with secrets is world-readable', 'CWE-538', 'T1552.001',
          'The file contains stats/userlist/Data Plane credentials and is readable by every local user.',
          'chmod 0640 (root:haproxy) and move secrets into a root-only include.'),
    _rule('OHX-088', 'auth', 'medium', 'Default / weak credential in userlist', 'CWE-521', 'T1110.001',
          'An insecure-password value is a known default or shorter than the configured minimum.',
          'Use long random passwords stored as SHA-512 hashes.'),
    # ── Files ───────────────────────────────────────────────────
    _rule('OHX-090', 'files', 'critical', 'TLS private key (PEM) world-readable', 'CWE-732', 'T1552.004',
          'A certificate bundle referenced by "crt" / "crt-list" holds a private key and is readable by all'
          ' local users. Stealing it allows impersonation and, without PFS, decryption of captured traffic.',
          'chown root:haproxy and chmod 0640 (or 0600) every PEM bundle and its directory.'),
    _rule('OHX-091', 'files', 'low', 'TLS private key group-readable', 'CWE-732', 'T1552.004',
          'A PEM bundle with a private key is group-readable. Acceptable only if the group is the dedicated'
          ' haproxy group.', 'Verify group ownership; prefer 0600 owned by the loading user.'),
    _rule('OHX-092', 'files', 'high', 'Referenced file world-writable', 'CWE-732', 'T1565.001',
          'A PEM, crt-list, map, ACL, Lua or included configuration file is writable by every local user.'
          ' Tampering allows certificate replacement, routing hijack or ACL bypass on next reload.',
          'chmod o-w and keep the file owned by root.'),
    _rule('OHX-093', 'files', 'medium', 'Map / ACL file group-writable', 'CWE-732', 'T1565.001',
          'A map or ACL pattern file used for routing / allow-lists is group-writable; group members can'
          ' change access policy.', 'chmod 0644 root:root (update via Runtime API or CM tooling).'),
    _rule('OHX-094', 'files', 'info', 'Referenced file not found', 'CWE-1068', '',
          'A crt / crt-list / ca-file / map / ACL file referenced in the configuration does not exist under'
          ' the audited root, so it could not be checked.', 'Verify the path (or audit with --root).'),
    _rule('OHX-095', 'files', 'medium', 'Main configuration world-writable / insecure', 'CWE-732', 'T1543',
          'haproxy.cfg or a conf.d fragment is world-writable (o+w) — any local user can add an admin socket or'
          ' external-check on next reload.', 'chown root:haproxy; chmod 0640.'),
    _rule('OHX-096', 'files', 'low', 'PEM bundle without private key or expired-looking chain', 'CWE-1068', '',
          'A crt file contains no private key block. HAProxy will look for a .key sidecar; if missing the'
          ' listener fails at reload.', 'Ship key and chain in the same PEM, or provide the .key file.'),
    _rule('OHX-097', 'files', 'medium', 'Certificate directory world-writable', 'CWE-732', 'T1565.001',
          'A "crt" directory or crt-base is world-writable; new rogue certificates can be dropped in and'
          ' served for arbitrary SNI names.', 'chmod 0750 root:haproxy.'),
    # ── Data Plane API ──────────────────────────────────────────
    _rule('OHX-100', 'dataplane', 'high', 'Data Plane API bound to all interfaces', 'CWE-1327', 'T1133',
          'dataplaneapi "host" is 0.0.0.0 / :: (or unset → all). The API can rewrite and reload the whole'
          ' HAProxy configuration.', 'Bind to 127.0.0.1 and front it with an authenticated, ACL-restricted'
          ' TLS listener if remote access is needed.', 'dataplane'),
    _rule('OHX-101', 'dataplane', 'high', 'Data Plane API user with plaintext password', 'CWE-256', 'T1552.001',
          'A Data Plane API user is declared with "insecure: true" / a non-hashed password in dataplaneapi.yml'
          ' (or an insecure-password userlist).', 'Store a SHA-512 crypt hash ("insecure: false").',
          'dataplane'),
    _rule('OHX-102', 'dataplane', 'medium', 'Data Plane API without TLS', 'CWE-319', 'T1040',
          'No tls_certificate / tls_key and scheme is http: API Basic credentials and configuration bodies travel'
          ' in clear text.', 'Configure "scheme: [https]" with tls_certificate/tls_key, or keep it on loopback.',
          'dataplane'),
    _rule('OHX-103', 'dataplane', 'high', 'Data Plane API default / weak password', 'CWE-1392', 'T1078.001',
          'The Data Plane API credential is a documentation / tutorial default or shorter than the minimum.',
          'Set a long random password and store only its hash.', 'dataplane'),
    _rule('OHX-104', 'dataplane', 'medium', 'dataplaneapi.yml readable by all users', 'CWE-538', 'T1552.001',
          'The Data Plane API configuration (credentials, paths) is world-readable.', 'chmod 0600 root:root.',
          'dataplane'),
    _rule('OHX-105', 'dataplane', 'medium', 'Data Plane API working directory world-writable', 'CWE-732', 'T1565.001',
          'transaction_dir / backups_dir / maps_dir / ssl_certs_dir is writable by every local user. Pending'
          ' transactions and stored maps or certificates are committed to haproxy.cfg on the next API call, so'
          ' local users can smuggle configuration (admin sockets, external checks) into production.',
          'chown the directories to the dataplaneapi user and chmod 0700.', 'dataplane'),
    # ── Peers & resolvers ───────────────────────────────────────
    _rule('OHX-110', 'peers', 'medium', 'Peers synchronisation without TLS', 'CWE-319', 'T1557',
          'A "peers" section exchanges stick-table contents (client IPs, counters, session affinity) with remote'
          ' peers in clear text and without authentication; a rogue peer can poison rate-limit tables.',
          'Add "ssl crt ... ca-file ... verify required" to the peers bind and "ssl verify required" to'
          ' remote peer lines (HAProxy 2.0+).'),
    _rule('OHX-111', 'peers', 'info', 'resolvers section present (informational)', '', '',
          'DNS-based server discovery is configured. It is not a vulnerability in itself and is listed for'
          ' inventory only.', '—'),
    _rule('OHX-112', 'peers', 'info', 'Resolvers using public DNS servers', 'CWE-350', 'T1584.002',
          'Backend discovery queries public resolvers (8.8.8.8, 1.1.1.1 ...): spoofed or hijacked answers could'
          ' redirect traffic.', 'Use internal resolvers (and DNSSEC-validating ones where possible).'),
    _rule('OHX-113', 'peers', 'low', 'Peers listener bound to all interfaces', 'CWE-1327', 'T1046',
          'The local peer bind is on 0.0.0.0 / :: — stick-tables accept pushes from any host.',
          'Bind peers to the cluster interconnect address only and firewall it.'),
    # ── Version ─────────────────────────────────────────────────
    _rule('OHX-115', 'version', 'info', 'End-of-life HAProxy version', 'CWE-1104', 'T1190',
          'The declared / detected HAProxy branch is out of community support and no longer receives security'
          ' fixes (e.g. CVE-2023-25725 / CVE-2023-40225 request smuggling).',
          'Upgrade to a supported LTS branch (2.8 / 3.0 / 3.2).'),
    _rule('OHX-116', 'version', 'info', 'Deprecated / removed directives found', 'CWE-477', '',
          'reqadd/reqrep/rspadd/reqdeny/block/... were removed in 2.1; their presence implies a legacy, likely'
          ' EOL HAProxy build.', 'Migrate to http-request / http-response rules and upgrade.'),
    # ── Hygiene / pass ──────────────────────────────────────────
    _rule('OHX-120', 'parser', 'low', 'Duplicate section name', 'CWE-1068', '',
          'Two frontends/backends/listen sections share a name; HAProxy refuses to start or later fragments'
          ' silently shadow earlier ones in conf.d setups.', 'Rename one of the sections.'),
    _rule('OHX-121', 'parser', 'low', 'Directive outside of any section', 'CWE-1068', '',
          'A keyword appears before the first section header and is ignored or rejected.', 'Move it into'
          ' global / defaults.'),
    _rule('OHX-122', 'parser', 'info', 'Unknown section keyword', 'CWE-1068', '',
          'An unrecognised top-level keyword was found (typo?).', 'Check spelling.'),
    _rule('OHX-123', 'tls', 'pass', 'Modern TLS baseline enforced', '', '',
          'Global TLS options disable legacy protocols and pin strong ciphers.', '—'),
    _rule('OHX-124', 'socket', 'pass', 'Runtime socket locked down', '', '',
          'The stats socket is a UNIX socket with mode 600/660.', '—'),
    _rule('OHX-125', 'http', 'pass', 'Smuggling header-name restriction active', '', '',
          'option http-restrict-req-hdr-names is set to reject or delete.', '—'),
    _rule('OHX-126', 'privilege', 'pass', 'Privilege separation in place', '', '',
          'chroot plus unprivileged user/group are configured.', '—'),
    _rule('OHX-900', 'parser', 'info', 'Configuration summary', '', '',
          'Parsed configuration overview.', '—'),
    _rule('OHX-901', 'parser', 'info', 'Internal check error', '', '',
          'A check raised an unexpected exception.', 'Report this to owlsec.org.'),
    _rule('OHX-902', 'parser', 'info', 'File could not be read', '', '',
          'I/O error reading a configuration file.', 'Check path and permissions.'),
])
