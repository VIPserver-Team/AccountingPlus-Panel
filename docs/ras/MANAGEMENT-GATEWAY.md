# Open Panel: the management gateway (Sanaei / 3x-ui)

The Owner opens a panel's own web interface from a Mac or a phone, on any network, without a management port on the Internet and without a server firewall change.

## How it works

A panel installed by AccountingPlus listens on its server's loopback address. AccountingPlus already holds an SSH connection to that server. The gateway carries the browser's requests through it:

```
Owner's browser --HTTPS--> dedicated gateway host --> AccountingPlus /gw/<token>/... --SSH (curl on the server's loopback)--> panel
```

* **Create** (Sanaei page, Owner only): "Create access link" asks for the Owner's password again, then returns `https://<gateway host>/<token>/<login path>/`. One link per panel; a new one ends the old; 30 minutes, renewed by use, never past 4 hours; "Close access" ends it at once. Every open and close is audited (the token is never written anywhere readable).
* **Inside the link** the panel's own login page is shown. The gateway never logs in for the Owner: knowing the link is not enough, the panel's username and password are still needed (the screen shows the username; the password is behind "type your password again").
* **What the gateway forwards:** GET and POST to the panel's own login path only; text bodies up to 1 MiB; responses up to 8 MiB; the headers `Content-Type`, `Accept`, `Accept-Language`, `X-CSRF-Token`, `X-Requested-With` and the panel's own cookie. Never the Owner's AccountingPlus token, `Referer`, `Origin` or `X-Forwarded-*`. Redirects stay inside the gateway; a redirect anywhere else is dropped.
* **What it rewrites:** the panel writes its base path (`/<login path>/`) into its pages and scripts; the gateway puts the session in front of it so the browser stays inside. Cookies get the gateway path and `Secure; HttpOnly` and lose `Domain`. The panel's own `Content-Security-Policy` is dropped, because the gateway host's reverse-proxy rule decides it.

* **Logs:** the link carries the session token in its path, so it appears in the reverse proxy's and the API's access logs. It is only valid for the minutes the session lasts and ends when closed, so a token found in an old log opens nothing; keep those logs private all the same.

## Why a separate host name

The panel's pages need inline scripts and `eval`. AccountingPlus' own origin (strict CSP, the Owner's session in `localStorage`) must never run them. The gateway is therefore meant for a dedicated host name, which gives the panel pages their own browser origin. Without `NG_GATEWAY_BASE_URL` the feature opens nothing and the Sanaei page lists exactly what is missing.

## What is implemented and tested (fixtures only)

`ng/ras/gateway.py`, `ng/ras/gateway_runner.py`, the routes under `/api/ras/endpoint/{id}/gateway` and `/gw/{token}/{path}`, the Sanaei page block, `tests/test_panel_gateway.py` (9 tests) and browser scenario U28. The tests use a FIXTURE panel that behaves the way 3x-ui is documented to (base path written into pages, cookie login, redirect to the login page, JSON API, binary asset). They prove who may open a session, what is forwarded and rewritten, and what is refused.

## What needs a live check (NOT verified)

| # | Check | Needs |
|---|---|---|
| G1 | A real 3x-ui renders and works behind the rewrite: login, inbound list, add and edit a client, settings, the live status. 3x-ui may use a WebSocket for status: the gateway does not carry WebSockets (GET/POST only), so that part would degrade. | a disposable 3x-ui, or an existing panel with the Owner's say-so |
| G2 | The dedicated host works end to end: DNS name, certificate, reverse-proxy rule (below), `NG_GATEWAY_BASE_URL`, API restart. | a host name under the Owner's control; nginx change on the AccountingPlus server (outside `deploy.py`, needs approval) |
| G3 | The panel's pages run under the reverse-proxy rule's headers (no AccountingPlus CSP on that name). | G2 |
| G4 | Speed: every request is one SSH session. `NG_GATEWAY_SSH_MUX=1` keeps one connection per server (off by default until checked that the SSH control master does not hold a caller's pipes open). | G2 |
| G5 | A phone on mobile data opens the link and signs in. | G2 |
| G6 | Several API workers: sessions live in the shared state file when `NG_API_WORKERS` > 1 (covered by the same store as "type your password again"); check a link opened through one worker works through the other. | G2 on the 2-worker TEST |

## The reverse-proxy rule (an example, NOT applied anywhere)

```nginx
server {
    listen 443 ssl;
    server_name panel-gw.example.net;                 # = the host in NG_GATEWAY_BASE_URL
    ssl_certificate     /etc/letsencrypt/live/panel-gw.example.net/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/panel-gw.example.net/privkey.pem;
    client_max_body_size 2m;
    add_header Referrer-Policy "no-referrer" always;
    add_header X-Content-Type-Options "nosniff" always;
    # NO Content-Security-Policy here: this name is only for the panel pages, on their own origin.
    location / {
        proxy_pass http://<the API upstream>/gw/;      # every path becomes /gw/<token>/<login path>/...
        proxy_set_header Host $host;
        proxy_read_timeout 60s;
    }
}
```

## A finding that matters here (Proxy server, read-only look 2026-12-08)

On a server with no active firewall the panel is NOT private: x-ui listens on all interfaces. On the server "Proxy" (`ufw inactive`, `iptables -P INPUT ACCEPT`) x-ui listens on `*:2053` and `*:2096` over plain HTTP, reachable from the Internet behind a random login path. The product never opens the management port, but it also does not close it. With the gateway in use the panel should listen on loopback only (`x-ui setting -listenIP 127.0.0.1`, then `systemctl restart x-ui`). That is a change to a real server and needs its own approval; it is not done by this release.
