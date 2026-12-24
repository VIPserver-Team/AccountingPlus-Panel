"""Domain access plan and refusal boundaries; no SSH, DNS writes, real certificate or live proxy changes."""
import pytest
from ng.ras.sanaei_access import origin,nginx_config,configure

def test_isolated_domain_and_loopback_origin_keep_auth_routes():
    body=nginx_config('panel.example.test','http://127.0.0.1:2053/secret-path/')
    assert 'listen 443 ssl;' in body and 'server_name panel.example.test;' in body
    assert 'proxy_pass http://127.0.0.1:2053;' in body
    assert 'TLSv1.2 TLSv1.3' in body and 'proxy_cookie_flags' in body
    assert 'ssl_verify' not in body and 'auth_basic off' not in body
    assert 'location / {' in body # prefix is retained, no invented alternative gateway domain
    for bad in ['https://panel.example.test/','http://10.0.0.1:2053/','http://user:pass@127.0.0.1:2053/']:
        with pytest.raises(ValueError):nginx_config('panel.example.test',bad)

@pytest.mark.parametrize('bad',['acc.darkpv.top','panel.example.test;rm -rf /','http://panel.example.test','localhost'])
def test_bad_or_accounting_origin_is_refused(bad):
    with pytest.raises(ValueError):origin(bad)

def test_configuration_has_ownership_validation_rollback_and_no_firewall_writes():
    calls=[]
    def run(command,timeout,stdin):calls.append((command,stdin));return 0,'access_configured'
    assert configure(run,'panel.example.test','http://127.0.0.1:2053/path/') is False
    command,config=calls[0]
    assert 'nginx -t' in command and 'access_file_unowned' in command
    assert 'renewal-hooks/deploy/85-accountingplus-sanaei-panel.example.test' in command
    assert '$RENEWED_LINEAGE' in command and 'systemctl reload nginx' in command
    assert 'cp "$old" "$file"' in command
    assert not any(word in command for word in ['iptables','nft ','ufw ','systemctl restart x-ui','xray'])
    assert 'listen 2053' not in config
    with pytest.raises(ValueError,match='access_domain_in_use'):
        configure(lambda *args:(1,'access_domain_in_use'),'panel.example.test','http://127.0.0.1:2053/path/')


def test_new_install_can_bind_loopback_without_changing_legacy_install_defaults():
    from ng.ras.sanaei_install import plan
    old=plan({'ssh_target':'root@panel.example.test'})
    new=plan({'ssh_target':'root@panel.example.test','bind_loopback':True})
    assert '-listenIP 127.0.0.1' not in str(old['steps'])
    assert '-listenIP 127.0.0.1' in str(new['steps'])
