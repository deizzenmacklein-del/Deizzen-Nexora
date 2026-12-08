#!/usr/bin/env python3
"""DEIZZEN NEXORA 3.0 - Ubuntu 24.04 VPS protocol manager.

Implements managed SSH accounts, SSH-over-WebSocket TCP bridge, Nginx WebSocket
fronting, and Xray Trojan/VLESS/VMess account CRUD with expiry enforcement.
Run: sudo python3 DEIZZEN_NEXORA_3.0.py
Non-mutating checks: python3 DEIZZEN_NEXORA_3.0.py --self-test
"""
from __future__ import annotations
import argparse, base64, datetime as dt, ipaddress, json, os, pwd, re, secrets
import shutil, socket, ssl, subprocess, sys, tempfile, time, urllib.parse, uuid
from pathlib import Path

VERSION = '3.0.0'
ROOT = Path('/etc/deizzen-nexora')
DB = ROOT / 'accounts.json'
XRAY = Path('/usr/local/etc/xray/config.json')
XRAY_BIN = Path('/usr/local/bin/xray')
BRIDGE = Path('/usr/local/lib/deizzen-nexora/ws_bridge.py')
BRIDGE_SERVICE = Path('/etc/systemd/system/nexora-ssh-ws.service')
NGINX_SNIPPET = Path('/etc/nginx/conf.d/nexora-ws.conf')
LOG = Path('/var/log/deizzen-nexora.log')
SERVER_SETTINGS = ROOT / 'server.json'
NAME_RE = re.compile(r'^[a-z_][a-z0-9_-]{1,30}$')
DOMAIN_RE = re.compile(r'^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$')


def run(cmd, *, input_text=None, timeout=90, check=False):
    p = subprocess.run(cmd, input=input_text, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError((p.stderr or p.stdout or f'Command failed: {cmd[0]}').strip())
    return p


def root_required():
    if os.geteuid() != 0:
        raise RuntimeError('Run this operation as root: sudo python3 DEIZZEN_NEXORA_3.0.py')


def os_check():
    data = {}
    for line in Path('/etc/os-release').read_text().splitlines():
        if '=' in line:
            k, v = line.split('=', 1); data[k] = v.strip('"')
    if data.get('ID') != 'ubuntu' or data.get('VERSION_ID') != '24.04':
        raise RuntimeError(f"This build targets Ubuntu 24.04 only (detected {data.get('PRETTY_NAME','unknown')}).")
    if Path('/proc/1/comm').read_text().strip() != 'systemd':
        raise RuntimeError('systemd PID 1 is required; refusing container/chroot install.')


def log(msg):
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    with LOG.open('a') as f: f.write(f'{dt.datetime.now().isoformat(timespec="seconds")} {msg}\n')
    os.chmod(LOG, 0o600)


def load_db():
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not DB.exists(): return {'accounts': []}
    try:
        d = json.loads(DB.read_text())
        if not isinstance(d, dict) or not isinstance(d.get('accounts'), list): raise ValueError('bad schema')
        return d
    except Exception as e:
        raise RuntimeError(f'Account database is unreadable; refusing changes: {e}')


def save_db(d):
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='accounts.', dir=ROOT)
    try:
        with os.fdopen(fd, 'w') as f: json.dump(d, f, indent=2); f.write('\n'); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        if DB.exists(): shutil.copy2(DB, DB.with_suffix('.json.bak'))
        os.replace(tmp, DB)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


def backup(path):
    if path.exists():
        dest = path.with_name(path.name + '.nexora-' + dt.datetime.now().strftime('%Y%m%d%H%M%S') + '.bak')
        shutil.copy2(path, dest); return dest
    return None


def validate_name(name):
    if not NAME_RE.fullmatch(name): raise ValueError('Username must be 2–31 characters: lowercase letters, digits, _ or -; first character must be a letter or _.')


def account_find(db, proto, name):
    for a in db['accounts']:
        if a['proto'] == proto and a['name'] == name: return a
    return None


def xray_base():
    if XRAY.exists():
        try: d = json.loads(XRAY.read_text())
        except Exception: raise RuntimeError('Existing Xray JSON is invalid; refusing to overwrite it.')
    else: d = {'log': {'loglevel':'warning'}, 'inbounds': [], 'outbounds':[{'protocol':'freedom','tag':'direct'}]}
    d.setdefault('inbounds', []); d.setdefault('outbounds', [{'protocol':'freedom','tag':'direct'}])
    return d


def write_xray(d):
    XRAY.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(d, indent=2) + '\n'
    fd, tmp = tempfile.mkstemp(prefix='config.', dir=XRAY.parent)
    try:
        with os.fdopen(fd,'w') as f: f.write(raw); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        # Validate candidate before replacing active config.
        test = run([str(XRAY_BIN), 'run', '-test', '-config', tmp], timeout=30)
        if test.returncode: raise RuntimeError('Xray rejected the candidate config: ' + (test.stderr or test.stdout).strip())
        backup(XRAY); os.replace(tmp, XRAY)
        run(['systemctl','restart','xray'], check=True)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


def xray_inbound(d, tag):
    for i in d['inbounds']:
        if i.get('tag') == tag: return i
    return None


def xray_add(proto, name, expiry, domain):
    db = load_db()
    if account_find(db, proto, name): raise RuntimeError('That protocol username already exists.')
    d = xray_base()
    if proto == 'trojan':
        tag, port = 'nexora-trojan', 8443
        inbound = xray_inbound(d, tag)
        if inbound is None:
            inbound = {'tag':tag,'listen':'0.0.0.0','port':port,'protocol':'trojan','settings':{'clients':[]},'streamSettings':{'network':'tcp','security':'tls','tlsSettings':{'certificates':[{'certificateFile':f'/etc/letsencrypt/live/{domain}/fullchain.pem','keyFile':f'/etc/letsencrypt/live/{domain}/privkey.pem'}]}}}
            d['inbounds'].append(inbound)
        credential = secrets.token_urlsafe(24)
        inbound['settings'].setdefault('clients',[]).append({'password':credential,'email':f'{name}@nexora'})
        link = f'trojan://{credential}@{domain}:{port}#{urllib.parse.quote(name)}'
    else:
        proto_tag = 'nexora-' + proto
        port = 10001 if proto == 'vless' else 10002
        inbound = xray_inbound(d, proto_tag)
        if inbound is None:
            settings = {'clients':[], 'decryption':'none'} if proto == 'vless' else {'clients':[]}
            if proto == 'vmess': settings = {'clients':[]}
            inbound = {'tag':proto_tag,'listen':'127.0.0.1','port':port,'protocol':proto,'settings':settings,'streamSettings':{'network':'ws','security':'none','wsSettings':{'path':'/'+proto}}}
            d['inbounds'].append(inbound)
        credential = str(uuid.uuid4())
        inbound['settings']['clients'].append({'id':credential,'email':f'{name}@nexora','alterId':0} if proto == 'vmess' else {'id':credential,'email':f'{name}@nexora'})
        if proto == 'vless':
            link = f'vless://{credential}@{domain}:443?encryption=none&security=tls&type=ws&host={domain}&path=%2Fvless#{urllib.parse.quote(name)}'
        else:
            vm = {'v':'2','ps':name,'add':domain,'port':'443','id':credential,'aid':'0','net':'ws','type':'none','host':domain,'path':'/vmess','tls':'tls'}
            link = 'vmess://' + base64.b64encode(json.dumps(vm,separators=(',',':')).encode()).decode()
    write_xray(d)
    db['accounts'].append({'proto':proto,'name':name,'credential':credential,'expiry':expiry,'status':'ACTIVE','created':dt.date.today().isoformat(),'domain':domain})
    save_db(db); log(f'created {proto} account {name}')
    return credential, link


def xray_remove(proto, name):
    db = load_db(); rec = account_find(db, proto, name)
    if not rec: raise RuntimeError('Managed account not found.')
    d = xray_base(); tag = 'nexora-trojan' if proto == 'trojan' else 'nexora-' + proto
    inbound = xray_inbound(d, tag)
    if not inbound: raise RuntimeError('Xray inbound missing; refusing registry-only deletion.')
    clients = inbound.get('settings',{}).get('clients',[])
    key = 'password' if proto == 'trojan' else 'id'
    before = len(clients); inbound['settings']['clients'] = [c for c in clients if c.get(key) != rec['credential']]
    if len(inbound['settings']['clients']) != before - 1: raise RuntimeError('Could not uniquely identify client; no changes made.')
    write_xray(d); db['accounts'].remove(rec); save_db(db); log(f'deleted {proto} account {name}')


def ssh_create(name, password, expiry):
    root_required(); validate_name(name)
    if user_exists(name): raise RuntimeError('Linux username already exists; refusing to modify an unmanaged account.')
    run(['useradd','-m','-s','/bin/bash','-e',expiry,name], check=True)
    p = run(['chpasswd'], input_text=f'{name}:{password}\n')
    if p.returncode:
        run(['userdel','-r',name]); raise RuntimeError('Password setup failed: '+p.stderr.strip())
    run(['chage','-E',expiry,name], check=True)
    db=load_db(); db['accounts'].append({'proto':'ssh','name':name,'expiry':expiry,'status':'ACTIVE','created':dt.date.today().isoformat()}); save_db(db)
    log(f'created ssh account {name}')


def user_exists(name):
    try: pwd.getpwnam(name); return True
    except KeyError: return False


def ssh_delete(name):
    db=load_db(); rec=account_find(db,'ssh',name)
    if not rec: raise RuntimeError('Managed SSH account not found; refusing to touch system account.')
    run(['userdel','-r',name], check=True); db['accounts'].remove(rec); save_db(db); log(f'deleted ssh account {name}')


def expire_sweep():
    db=load_db(); today=dt.date.today().isoformat(); changed=[]
    for a in db['accounts']:
        if a['expiry'] < today and a.get('status') == 'ACTIVE':
            if a['proto']=='ssh' and user_exists(a['name']): run(['usermod','-L',a['name']], check=True)
            elif a['proto'] in ('trojan','vless','vmess'):
                # Remove expired client from live Xray config; keep record marked expired.
                try: xray_remove(a['proto'],a['name'])
                except Exception: pass
            a['status']='EXPIRED'; changed.append(a['name'])
    save_db(db); return changed


def install_xray():
    if not shutil.which('curl'): raise RuntimeError('curl is required.')
    run(['bash','-lc','curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh | bash'],timeout=300,check=True)
    if not XRAY_BIN.exists(): raise RuntimeError('Xray installer completed but binary was not found.')


def install_packages():
    os_check(); run(['apt-get','update'],timeout=300,check=True)
    run(['apt-get','install','-y','python3','curl','jq','nginx','certbot','python3-certbot-nginx','openssl','iproute2','cron'],timeout=600,check=True)
    install_xray()
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not XRAY.exists():
        XRAY.parent.mkdir(parents=True, exist_ok=True)
        XRAY.write_text(json.dumps({'log':{'loglevel':'warning'},'inbounds':[],'outbounds':[{'protocol':'freedom','tag':'direct'}]},indent=2)+'\n')
        os.chmod(XRAY,0o600)
    test=run([str(XRAY_BIN),'run','-test','-config',str(XRAY)],timeout=30)
    if test.returncode: raise RuntimeError('Initial Xray configuration failed validation: '+(test.stderr or test.stdout).strip())
    run(['systemctl','enable','--now','xray'],check=True)
    # Install this exact source as the permanent management command.
    source=Path(__file__).resolve()
    target=Path('/usr/local/lib/deizzen-nexora/nexora.py')
    target.parent.mkdir(parents=True,exist_ok=True)
    shutil.copy2(source,target); os.chmod(target,0o755)
    link=Path('/usr/local/sbin/nexora')
    if link.exists() or link.is_symlink(): link.unlink()
    link.symlink_to(target)
    cron=Path('/etc/cron.d/deizzen-nexora')
    cron.write_text('17 3 * * * root /usr/bin/python3 '+str(target)+' --sweep >/var/log/deizzen-nexora-expiry.log 2>&1\n')
    os.chmod(cron,0o644)
    run(['systemctl','enable','--now','cron'],check=True)
    if not DB.exists(): save_db({'accounts':[]})
    log('installed DEIZZEN NEXORA 3.0 base')


# Small RFC6455 bridge: accepts WebSocket and tunnels raw TCP bytes to local SSH.
BRIDGE_SOURCE = r'''#!/usr/bin/env python3
import asyncio, base64, hashlib, struct
HOST='127.0.0.1'; PORT=22; WS_PORT=8080
async def exact(r,n): return await r.readexactly(n)
async def handler(reader,writer):
    try:
        head=await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"),10)
        lines=head.decode('latin1').split('\r\n'); headers={}
        for line in lines[1:]:
            if ':' in line:
                k,v=line.split(':',1); headers[k.strip().lower()]=v.strip()
        if lines[0].split(' ')[0] != 'GET' or headers.get('upgrade','').lower()!='websocket' or 'upgrade' not in headers.get('connection','').lower():
            writer.write(b'HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n'); await writer.drain(); return
        key=headers.get('sec-websocket-key','')
        if not key: return
        accept=base64.b64encode(hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
        writer.write(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\n\r\n').encode()); await writer.drain()
        remote_r,remote_w=await asyncio.open_connection(HOST,PORT)
        async def ws_to_tcp():
            while True:
                h=await exact(reader,2); fin=h[0]&128; opcode=h[0]&15; masked=h[1]&128; ln=h[1]&127
                if ln==126: ln=struct.unpack('!H',await exact(reader,2))[0]
                elif ln==127: ln=struct.unpack('!Q',await exact(reader,8))[0]
                if ln>1048576: return
                mask=await exact(reader,4) if masked else b''; data=await exact(reader,ln)
                if masked: data=bytes(b^mask[i%4] for i,b in enumerate(data))
                if opcode==8: return
                if opcode==9: writer.write(bytes([0x8a,len(data)])+data); await writer.drain(); continue
                if opcode in (1,2,0): remote_w.write(data); await remote_w.drain()
        async def tcp_to_ws():
            while True:
                data=await remote_r.read(65536)
                if not data: return
                n=len(data); prefix=bytes([0x82])
                if n<126: prefix+=bytes([n])
                elif n<65536: prefix+=bytes([126])+struct.pack('!H',n)
                else: prefix+=bytes([127])+struct.pack('!Q',n)
                writer.write(prefix+data); await writer.drain()
        tasks=[asyncio.create_task(ws_to_tcp()),asyncio.create_task(tcp_to_ws())]
        done,pending=await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
        for t in pending: t.cancel()
        remote_w.close(); await remote_w.wait_closed()
    except Exception: pass
    finally:
        writer.close()
        try: await writer.wait_closed()
        except Exception: pass
async def main():
    server=await asyncio.start_server(handler,'127.0.0.1',WS_PORT,limit=2*1024*1024)
    async with server: await server.serve_forever()
asyncio.run(main())
'''


def install_ws_bridge():
    BRIDGE.parent.mkdir(parents=True, exist_ok=True)
    BRIDGE.write_text(BRIDGE_SOURCE); os.chmod(BRIDGE,0o755)
    BRIDGE_SERVICE.write_text('[Unit]\nDescription=DEIZZEN NEXORA SSH WebSocket bridge\nAfter=network.target ssh.service\nWants=ssh.service\n[Service]\nType=simple\nExecStart=/usr/bin/python3 '+str(BRIDGE)+'\nRestart=always\nRestartSec=2\nUser=root\nNoNewPrivileges=true\nProtectSystem=strict\nProtectHome=true\nPrivateTmp=true\n[Install]\nWantedBy=multi-user.target\n')
    run(['systemctl','daemon-reload'],check=True); run(['systemctl','enable','--now','nexora-ssh-ws'],check=True)


def configure_nginx(domain):
    if not DOMAIN_RE.fullmatch(domain): raise ValueError('Enter a valid domain name.')
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    SERVER_SETTINGS.write_text(json.dumps({'domain':domain},indent=2)+'\n'); os.chmod(SERVER_SETTINGS,0o600)
    conf=f'''server {{
    listen 80;
    server_name {domain};
    location /.well-known/acme-challenge/ {{ root /var/www/html; }}
    location /ssh {{ proxy_pass http://127.0.0.1:8080; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade"; proxy_set_header Host $host; }}
    location /vless {{ proxy_pass http://127.0.0.1:10001; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade"; proxy_set_header Host $host; }}
    location /vmess {{ proxy_pass http://127.0.0.1:10002; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade"; proxy_set_header Host $host; }}
}}
'''
    NGINX_SNIPPET.parent.mkdir(parents=True,exist_ok=True); backup(NGINX_SNIPPET); NGINX_SNIPPET.write_text(conf)
    run(['nginx','-t'],check=True); run(['systemctl','reload','nginx'],check=True)
    run(['certbot','certonly','--webroot','-w','/var/www/html','-d',domain,'--non-interactive','--agree-tos','--register-unsafely-without-email'],timeout=300,check=True)
    # TLS vhost is separate so Nginx can route WS while keeping SSH TCP independent.
    conf2=f'''server {{
    listen 443 ssl;
    server_name {domain};
    ssl_certificate /etc/letsencrypt/live/{domain}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/{domain}/privkey.pem;
    location /ssh {{ proxy_pass http://127.0.0.1:8080; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade"; proxy_set_header Host $host; }}
    location /vless {{ proxy_pass http://127.0.0.1:10001; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade"; proxy_set_header Host $host; }}
    location /vmess {{ proxy_pass http://127.0.0.1:10002; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade"; proxy_set_header Host $host; }}
}}
'''
    # Keep one config file containing both vhosts.
    NGINX_SNIPPET.write_text(conf+conf2); run(['nginx','-t'],check=True); run(['systemctl','reload','nginx'],check=True)
    return True


def valid_expiry(s):
    d=dt.date.fromisoformat(s)
    if d < dt.date.today(): raise ValueError('Expiry date must be today or later.')
    return d.isoformat()


def prompt_domain():
    d=input('Domain (DNS A record must point to this VPS): ').strip().lower()
    if not DOMAIN_RE.fullmatch(d): raise ValueError('Invalid domain.')
    return d


def configured_domain():
    try: return json.loads(SERVER_SETTINGS.read_text()).get('domain','')
    except Exception: return ''

def print_account(proto,name,credential,expiry,link=None,domain=None):
    print('\n========== DEIZZEN NEXORA ACCOUNT ==========')
    print(f'Protocol : {proto.upper()}\nUsername : {name}\nCredential: {credential}\nExpiry   : {expiry}\nDomain   : {domain or "not configured"}')
    if link: print('Import   : '+link)
    if proto=='ssh' and domain:
        print(f'HTTP Custom / WebSocket details:\nHost: {domain}\nPort: 443\nPath: /ssh\nUpgrade: websocket\nPayload template: GET /ssh HTTP/1.1\\r\\nHost: {domain}\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\n\\r\\n')
    print('============================================\n')


def protocol_menu(proto):
    name=input(f'{proto.upper()} username/label: ').strip(); validate_name(name)
    expiry=valid_expiry(input('Expiry date (YYYY-MM-DD): ').strip()); domain=prompt_domain()
    cred,link=xray_add(proto,name,expiry,domain); print_account(proto,name,cred,expiry,link,domain)


def list_accounts():
    db=load_db()
    if not db['accounts']: print('No managed accounts.'); return
    print(f"{'PROTOCOL':10} {'USERNAME':20} {'EXPIRY':12} {'STATUS':10}")
    for a in db['accounts']: print(f"{a['proto']:10} {a['name']:20} {a['expiry']:12} {a.get('status','ACTIVE'):10}")


def ssh_menu():
    print('1 Create SSH account  2 Delete SSH account  0 Back'); c=input('Select: ').strip()
    if c=='1':
        name=input('Username: ').strip(); validate_name(name)
        pw=__import__('getpass').getpass('Password (simple passwords accepted): ')
        if not pw or '\n' in pw or ':' in pw: raise ValueError('Password cannot be empty or contain newline/colon.')
        expiry=valid_expiry(input('Expiry date (YYYY-MM-DD): ').strip()); ssh_create(name,pw,expiry)
        db=load_db(); rec=account_find(db,'ssh',name); domain=configured_domain()
        print_account('ssh',name,'(password set securely)',expiry,domain=domain)
    elif c=='2': ssh_delete(input('Managed SSH username: ').strip())


def menu():
    while True:
        print('\n╔══════════════════════════════════════════════╗\n║              DEIZZEN NEXORA 3.0             ║\n╚══════════════════════════════════════════════╝')
        print('1 SSH account management\n2 Create Trojan account\n3 Create VLESS account\n4 Create VMess account\n5 List accounts\n6 Install SSH-WebSocket bridge\n7 Configure domain, Nginx and TLS\n8 Expiry sweep\n0 Exit')
        c=input('Select: ').strip()
        try:
            if c=='1': ssh_menu()
            elif c in ('2','3','4'): protocol_menu({'2':'trojan','3':'vless','4':'vmess'}[c])
            elif c=='5': list_accounts()
            elif c=='6': root_required(); install_ws_bridge(); print('SSH-WebSocket bridge service installed and active.')
            elif c=='7': root_required(); d=prompt_domain(); configure_nginx(d); print('Nginx routes and TLS configured. Verify DNS and external port 80/443 reachability.')
            elif c=='8': root_required(); print('Expired: '+', '.join(expire_sweep()))
            elif c=='0': return
            else: print('Invalid choice.')
        except Exception as e: print('ERROR:',e)


def self_test():
    # Unit-level tests; fake service commands, never touch the host system.
    import tempfile
    assert NAME_RE.fullmatch('client_01') and not NAME_RE.fullmatch('Bad Name')
    assert DOMAIN_RE.fullmatch('vpn.example.com') and not DOMAIN_RE.fullmatch('bad_domain')
    compile(BRIDGE_SOURCE,'ws_bridge.py','exec')
    global ROOT, DB, XRAY, XRAY_BIN, LOG, run
    old=(ROOT,DB,XRAY,XRAY_BIN,LOG,run)
    try:
        with tempfile.TemporaryDirectory() as td:
            base=Path(td); ROOT=base/'etc'; DB=ROOT/'accounts.json'; XRAY=base/'xray'/'config.json'; XRAY_BIN=base/'xray-bin'; LOG=base/'nexora.log'
            def fake_run(cmd, **kwargs):
                class Result: returncode=0; stdout=''; stderr=''
                return Result()
            run=fake_run
            for proto in ('trojan','vless','vmess'):
                xray_add(proto,'alpha','2099-12-31','vpn.example.com')
                xray_add(proto,'beta','2099-12-31','vpn.example.com')
                xray_remove(proto,'alpha')
                config=json.loads(XRAY.read_text()); inbound=xray_inbound(config,'nexora-'+proto if proto!='trojan' else 'nexora-trojan')
                clients=inbound['settings']['clients']
                assert len(clients)==1 and clients[0].get('email')=='beta@nexora', f'{proto} deletion did not preserve the other client'
                db=load_db(); assert account_find(db,proto,'alpha') is None and account_find(db,proto,'beta') is not None
                # Reset config/database between protocol fixtures.
                XRAY.unlink(); DB.unlink()
    finally:
        ROOT,DB,XRAY,XRAY_BIN,LOG,run=old
    print('PASS: Python compilation; username/domain validation; WebSocket bridge source compilation; Trojan/VLESS/VMess config generation; selective per-client deletion preserving other users; registry consistency.')
    print('NOT TESTED: actual Xray binary validation, Ubuntu 24.04 installation, SSH login, Nginx TLS issuance, external HTTP Custom/Trojan/VLESS/VMess client connections.')


def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--self-test',action='store_true'); ap.add_argument('--install',action='store_true'); ap.add_argument('--sweep',action='store_true'); args=ap.parse_args()
    if args.self_test: self_test(); return
    root_required(); os_check()
    if args.install: install_packages(); print('Base installed. Run: sudo nexora'); return
    if args.sweep: print(expire_sweep()); return
    menu()

if __name__=='__main__':
    try: main()
    except KeyboardInterrupt: print('\nCancelled.'); sys.exit(130)
    except Exception as exc: print('FATAL:',exc,file=sys.stderr); sys.exit(1)
