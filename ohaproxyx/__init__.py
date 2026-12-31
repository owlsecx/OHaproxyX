# OHaproxyX — HAProxy Load-Balancer Configuration Auditor
# Stdlib parser for haproxy.cfg and conf.d (all sections, named defaults),
# crt / crt-list / map / acl files and the Data Plane API config. Checks the
# stats page, runtime socket, frontend/backend TLS and certificate
# verification, request smuggling and slowloris timeouts, maxconn, dropped
# privileges, userlists, peers TLS, PEM / crt-list / map / acl file
# permissions, Data Plane API exposure & credentials, and EOL version
# branches. Secrets masked everywhere, --root offline trees, CWE + MITRE
# references and TXT / Markdown / JSON / CSV / SARIF 2.1.0 exports.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
