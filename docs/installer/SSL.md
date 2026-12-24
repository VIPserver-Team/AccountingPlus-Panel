# SSL configuration and renewal

HTTPS uses Ubuntu's certbot package and Let's Encrypt HTTP-01 webroot validation. Public inbound **TCP 80** is mandatory, including when the panel uses HTTPS **8443** or another custom port. The installer never changes DNS or firewall rules.

Initial preflight requires all domain A/AAAA records to match addresses on the target. NAT/proxy arrangements require separate verification and are not automatically accepted. A local HTTP challenge check detects obvious routing mistakes; only successful ACME issuance verifies public validation. Do not mistake a self-check for independent global reachability evidence.

nginx initially serves the ACME challenge. Certbot obtains the certificate, a deploy hook validates and gracefully reloads nginx, `certbot.timer` is enabled, and `certbot renew --dry-run` checks staging renewal. After acquisition and the staging rehearsal, nginx enables TLS 1.2/1.3. The final HTTPS check verifies the certificate using the system trust store and configured name.

`sudo accountingplus renew` explicitly includes the deploy hook in its staging rehearsal with `--run-deploy-hooks`. The hook uses the active certificate. The command then attempts a normal renewal if the certificate is due and checks application health. For acceptance on an authorized disposable host, check trusted HTTPS from an independent client throughout renewal and reload. Record any refused or failed requests and, after a real renewal, verify the newly served certificate serial.

Failure does not become fake SSL success. The wizard offers deferred SSL on the selected port in HTTP mode, or preserves an interrupted installation. Check `/var/log/letsencrypt/letsencrypt.log` privately. Fix DNS/inbound port 80 and retry `sudo accountingplus ssl`; after an interrupted post-Owner installation use `sudo accountingplus recover` (or `--defer-ssl` to choose HTTP). No reinstall/database deletion is needed.

Changing an existing HTTP or HTTPS domain uses `accountingplus ssl --domain panel.example.com`. A failed certificate/health check restores the previous nginx configuration. Existing accounts and secrets are retained. For HTTP-only use, passwords travel in plaintext: use a trusted connection/SSH forwarding until HTTPS is enabled.

Real public issuance/renewal tests are **blocked without a disposable public test domain/host**. No certificate has been requested for the production domain during installer development.
