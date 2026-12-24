"""Dedicated HTTPS origin on the Sanaei server. No AccountingPlus-origin gateway or DNS writes."""
import json
import os
import shlex
from urllib.parse import urlsplit
from sqlalchemy import select
from ng.models import AuditEvent, RasEndpoint, ServerDomain, TunnelServer
from ng import progress
from ng.ras import certs
from ng.ras.transport import HttpsTransport
from ng.timeutil import utcnow

MARKER = '# AccountingPlus Sanaei access'

def origin(domain):
    domain=certs.fqdn(domain)
    accounting=urlsplit(os.environ.get('NG_PUBLIC_URL','https://acc.darkpv.top')).hostname
    if domain==accounting:
        raise ValueError('sanaei_separate_domain_required')
    return domain

def nginx_config(domain, endpoint):
    domain=origin(domain)
    parsed=urlsplit(endpoint)
    if parsed.scheme!='http' or parsed.hostname not in {'127.0.0.1','localhost'} or not parsed.port or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError('sanaei_loopback_required')
    # Preserve the complete panel path and its authenticated routes, including subscriptions/WebSocket requests.
    return f'''{MARKER}
server {{
    listen 443 ssl;
    server_name {domain};
    ssl_certificate /etc/letsencrypt/live/{domain}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/{domain}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    location / {{
        proxy_pass http://127.0.0.1:{parsed.port};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_cookie_flags ~ secure httponly samesite=lax;
    }}
}}
'''


def configure(run, domain, endpoint):
    config=nginx_config(domain,endpoint)
    path='/etc/nginx/conf.d/acctplus-sanaei-'+domain+'.conf'
    hook = f"/etc/letsencrypt/renewal-hooks/deploy/85-accountingplus-sanaei-{domain}"
    hook_body = f'''#!/bin/sh
{MARKER}
# Reload only this managed HTTPS origin after its certificate was renewed.
[ "$RENEWED_LINEAGE" = "/etc/letsencrypt/live/{domain}" ] || exit 0
[ -f "{path}" ] && head -1 "{path}" | grep -Fxq '{MARKER}' || exit 0
nginx -t >/dev/null 2>&1 && systemctl reload nginx
'''
    # Never install over an existing web service, take another vhost, or replace an unowned file.
    command=f'''set -eu
file={shlex.quote(path)}
listeners=$(ss -H -ltnp 'sport = :443' 2>/dev/null)
if [ -n "$listeners" ] && printf '%s\n' "$listeners" | grep -v '"nginx"' >/dev/null; then echo access_port_busy; exit 1; fi
if [ -e "$file" ] && ! head -1 "$file" | grep -Fxq {shlex.quote(MARKER)}; then echo access_file_unowned; exit 1; fi
if ! command -v nginx >/dev/null; then
  if ss -ltnH | awk '{{print $4}}' | grep -Eq ':(80|443)$'; then echo access_port_busy; exit 1; fi
  export DEBIAN_FRONTEND=noninteractive
  apt-get -qq update && apt-get -y -qq --no-install-recommends install nginx-light >/dev/null 2>&1
  # Only the fresh package's default site, never a pre-existing nginx installation.
  if [ "$(readlink /etc/nginx/sites-enabled/default || true)" = /etc/nginx/sites-available/default ]; then rm /etc/nginx/sites-enabled/default; fi
fi
if nginx -T 2>/dev/null | grep -E 'server_name[[:space:]]+{domain.replace('.', '[.]')}[[:space:];]' >/dev/null && [ ! -f "$file" ]; then echo access_domain_in_use; exit 1; fi
hook={shlex.quote(hook)}
if [ -e "$hook" ] && ! sed -n '2p' "$hook" | grep -Fxq {shlex.quote(MARKER)}; then echo access_file_unowned; exit 1; fi
mkdir -p /etc/letsencrypt/renewal-hooks/deploy
cat > "$hook" <<'ACCOUNTINGPLUS_SANAEl_RENEWAL'
{hook_body}ACCOUNTINGPLUS_SANAEl_RENEWAL
chmod 700 "$hook"
old=$(mktemp); fresh=$(mktemp); had=0
[ ! -f "$file" ] || {{ cp "$file" "$old"; had=1; }}
cat > "$fresh"
if [ "$had" = 1 ] && cmp -s "$file" "$fresh"; then rm -f "$old" "$fresh"; echo access_reused; exit 0; fi
cp "$fresh" "$file"; chmod 644 "$file"
if ! nginx -t >/dev/null 2>&1 || ! systemctl reload nginx; then
  if [ "$had" = 1 ]; then cp "$old" "$file"; else rm -f "$file"; fi
  nginx -t >/dev/null 2>&1 && systemctl reload nginx || true
  rm -f "$old" "$fresh"; echo access_reload_failed; exit 1
fi
rm -f "$old" "$fresh"; echo access_configured
'''
    status,out=run(command,180,config)
    if status:
        known=('access_file_unowned','access_port_busy','access_domain_in_use','access_reload_failed')
        raise ValueError(next((k for k in known if k in out),'sanaei_access_failed'))
    return 'access_reused' in out

class PanelAccess:
    def __init__(self,ras):
        self.ras=ras
        self.probe=self._probe

    @staticmethod
    def _probe(url):
        transport=HttpsTransport(url)
        status,_,html=transport('GET','/')
        return status==200 and 'csrf-token' in html and ('password' in html.lower() or 'login' in html.lower())

    def view(self, actor, ident):
        self.ras._permit(actor,"endpoint",ident)
        with self.ras.sessions() as db:
            panel=self.ras._sanaei_endpoint(db,ident)
            if not panel.ssh_server_id:
                url=panel.endpoint if panel.endpoint.startswith('https://') and urlsplit(panel.endpoint).hostname not in {'localhost','127.0.0.1','::1','0.0.0.0'} else ''
                return {'domain':urlsplit(url).hostname or '', 'url':url,'state':'external' if url else 'unconfigured'}
            record=db.scalar(select(AuditEvent).where(AuditEvent.action=='sanaei.panel_access',AuditEvent.target_id==ident).order_by(AuditEvent.created_at.desc()))
            data=json.loads(record.detail) if record else {}
            domain=db.get(ServerDomain,panel.ssh_server_id)
            return {'domain':data.get('domain') or (domain.domain if domain else ''),'url':data.get('url',''), 'state':data.get('state','unconfigured')}

    def ensure(self,actor,ident,domain):
        self.ras._owner(actor)
        domain=origin(domain)
        with self.ras.sessions() as db:
            panel=self.ras._sanaei_endpoint(db,ident)
            if not panel.ssh_server_id:
                raise ValueError('sanaei_loopback_required')
            self.ras.setup._gate(actor,panel.ssh_server_id,write=True)
            certificate=db.get(ServerDomain,panel.ssh_server_id)
            if not certificate or certificate.domain!=domain or certificate.state!='active':
                raise ValueError('domain_certificate_required')
            server=db.get(TunnelServer,panel.ssh_server_id)
            dns=certs.dns_check(domain,server.host,self.ras.setup.resolver)
            if not dns['ok']:
                raise ValueError(dns['reason'])
            run=self.ras.tunnels.make_runner(server)
            endpoint=panel.endpoint
        progress.note("panel_https",detail=domain)
        reused=configure(run,domain,endpoint)
        url='https://'+domain+(urlsplit(endpoint).path or '/')
        progress.note("panel_browser",detail=domain)
        try:
            readable=self.probe(url)
        except ValueError:
            readable=False
        if not readable:
            raise ValueError('sanaei_browser_login_unreachable')
        with self.ras.sessions() as db:
            self.ras.directory._audit(db,actor.id,'sanaei.panel_access','ras_endpoint',ident,
                {'domain':domain,'url':url,'state':'https_verified','reused':reused})
            db.commit()
        return {'ok':True,'domain':domain,'url':url,'state':'https_verified','reused':reused,'browser_tested':False}
