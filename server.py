#!/usr/bin/env python3
"""Local desktop HTTP shell for GEO. No dependency installation is required."""
from __future__ import annotations
import argparse
import hmac
import json
import math
import mimetypes
import os
import signal
import socket
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, unquote
from geo_core import Core, DomainError

ROOT=Path(__file__).resolve().parent
MAX_BODY=5*1024*1024

class GEOHTTPServer(ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self,address,core,frontend=None):
        self.core=core
        self.frontend=Path(frontend or ROOT/'frontend').resolve()
        self.allowed_hosts={'127.0.0.1','localhost','::1'}
        extra_host=os.environ.get('GEO_ALLOWED_HOST','').strip()
        if extra_host:
            if any(c in extra_host for c in ('*','/',',',' ', '@')):
                raise ValueError('GEO_ALLOWED_HOST must be one exact hostname, without scheme or port')
            self.allowed_hosts.add(extra_host.lower())
        self.allowed_origin=os.environ.get('GEO_ALLOWED_ORIGIN','').strip().rstrip('/')
        if self.allowed_origin:
            origin=urlparse(self.allowed_origin)
            if origin.scheme not in ('http','https') or not origin.hostname or origin.path or origin.query or origin.fragment or origin.username or origin.password or '*' in self.allowed_origin:
                raise ValueError('GEO_ALLOWED_ORIGIN must be one exact origin')
            if origin.hostname.lower() not in self.allowed_hosts:
                raise ValueError('GEO_ALLOWED_ORIGIN hostname must also appear in GEO_ALLOWED_HOST')
        super().__init__(address,Handler)

class Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    server_version='GEO/1.0'

    def log_message(self,fmt,*args):
        # Query strings and request bodies may contain imported company materials.
        if len(args)>1:
            sys.stderr.write('[GEO HTTP] '+str(args[1])+'\n')

    def _json(self,status,data=None,error=None):
        payload={'ok':False,'error':error} if error else {'ok':True,'data':data}
        body=json.dumps(payload,ensure_ascii=False,allow_nan=False).encode('utf-8')
        self._send(status,body,'application/json; charset=utf-8')

    def _send(self,status,body=b'',content_type='text/plain; charset=utf-8',filename=None):
        self.send_response(status)
        self.send_header('Content-Type',content_type)
        self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Referrer-Policy','same-origin')
        self.send_header('X-Frame-Options','DENY')
        self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if filename:
            self.send_header('Content-Disposition',f'attachment; filename="{filename}"')
        self.end_headers()
        if self.command!='HEAD': self.wfile.write(body)

    def _safe_request(self,mutation=False):
        host=self.headers.get('Host','')
        try:
            parsed=urlparse('http://'+host)
            hostname=(parsed.hostname or '').lower()
            if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
                raise ValueError()
            port=parsed.port
        except ValueError: raise DomainError('Host 请求头无效','invalid_host',403)
        if hostname not in self.server.allowed_hosts:
            raise DomainError('仅允许当前本机工作台地址访问','invalid_host',403)
        # Local origin ports must match, avoiding access through arbitrary proxy hosts.
        preview_netloc=urlparse(self.server.allowed_origin).netloc.lower() if self.server.allowed_origin else ''
        explicit_preview=bool(preview_netloc and host.lower()==preview_netloc)
        if hostname in ('localhost','127.0.0.1','::1') and port not in (self.server.server_port, None) and not explicit_preview:
            raise DomainError('工作台端口不匹配','invalid_host',403)
        origin=self.headers.get('Origin')
        expected={'http://'+host,'https://'+host}
        if self.server.allowed_origin: expected.add(self.server.allowed_origin)
        if origin and origin.rstrip('/') not in expected:
            raise DomainError('拒绝跨站请求','origin_forbidden',403)
        if self.headers.get('Sec-Fetch-Site')=='cross-site':
            raise DomainError('拒绝跨站请求','origin_forbidden',403)
        if mutation:
            supplied=self.headers.get('X-GEO-CSRF','')
            if not hmac.compare_digest(supplied,self.server.core.csrf_token):
                raise DomainError('安全令牌失效，请刷新工作台后重试','csrf_failed',403)

    def _body(self):
        if self.headers.get('Transfer-Encoding'):
            raise DomainError('不支持分块请求','invalid_body',400)
        content_type=self.headers.get('Content-Type','').split(';',1)[0].strip()
        if content_type!='application/json': raise DomainError('请使用 application/json','invalid_content_type',415)
        try: length=int(self.headers.get('Content-Length','0'))
        except ValueError: raise DomainError('Content-Length 无效')
        if length<0 or length>MAX_BODY: raise DomainError('请求内容超过 5 MB 限制','payload_too_large',413)
        self.connection.settimeout(15)
        try:
            raw=self.rfile.read(length)
            if len(raw)!=length: raise ValueError('short body')
            def finite_float(value):
                number=float(value)
                if not math.isfinite(number): raise ValueError('nonfinite')
                return number
            data=json.loads(raw or b'{}',parse_constant=lambda value: (_ for _ in ()).throw(ValueError('nonfinite')),parse_float=finite_float)
        except (ValueError,UnicodeDecodeError,socket.timeout,RecursionError): raise DomainError('JSON 内容无效')
        if not isinstance(data,dict): raise DomainError('请求内容必须为 JSON 对象')
        return data

    def do_OPTIONS(self):
        self._json(403,error={'code':'origin_forbidden','message':'工作台仅接受同源请求'})

    def do_HEAD(self): self.do_GET()

    def do_GET(self):
        try:
            self._safe_request()
            path=unquote(urlparse(self.path).path)
            core=self.server.core
            if path=='/api/health': return self._json(200,{'status':'ok','version':'1.0.0','storage':'sqlite','local':True})
            if path=='/api/state': return self._json(200,core.state())
            if path=='/api/export':
                return self._send(200,json.dumps(core.export(),ensure_ascii=False,indent=2).encode(),'application/json; charset=utf-8','geo-backup.json')
            if path=='/api/reports/weekly': return self._send(200,core.weekly_report().encode(),'text/markdown; charset=utf-8','geo-weekly-report.md')
            if path.startswith('/api/templates/') and path.endswith('.csv'):
                kind=path.split('/')[-1][:-4]
                return self._send(200,core.csv_template(kind).encode(),'text/csv; charset=utf-8',f'geo-{kind}-template.csv')
            if path.startswith('/api/'):
                raise DomainError('接口不存在','not_found',404)
            relative=path.lstrip('/') or 'index.html'
            candidate=(self.server.frontend/relative).resolve()
            if not candidate.is_relative_to(self.server.frontend): raise DomainError('路径不可访问','forbidden',403)
            if not candidate.is_file():
                if '.' not in relative.rsplit('/',1)[-1]: candidate=self.server.frontend/'index.html'
                else: raise DomainError('文件不存在','not_found',404)
            if not candidate.is_file(): raise DomainError('界面文件尚未准备好','not_found',404)
            body=candidate.read_bytes()
            content_type=mimetypes.guess_type(candidate.name)[0] or 'application/octet-stream'
            if content_type.startswith('text/') or content_type in ('application/javascript','application/json'): content_type+='; charset=utf-8'
            self._send(200,body,content_type)
        except DomainError as exc: self._json(exc.status,error={'code':exc.code,'message':str(exc)})
        except (BrokenPipeError,ConnectionResetError): pass
        except Exception:
            self._json(500,error={'code':'internal_error','message':'处理失败，数据未被自动修改。请查看本机运行状态。'})

    def do_POST(self): self._mutate()
    def do_PATCH(self): self._mutate()
    def do_DELETE(self): self._json(405,error={'code':'method_not_allowed','message':'本版本不提供永久删除；可停用问题或使用演示重置。'})

    def _mutate(self):
        try:
            self._safe_request(True);data=self._body()
            path=unquote(urlparse(self.path).path)
            bits=path.strip('/').split('/')
            core=self.server.core
            if path=='/api/workspace' and self.command=='PATCH': result=core.update_workspace(data)
            elif path=='/api/settings' and self.command=='PATCH': result=core.update_settings(data)
            elif path=='/api/seed-demo' and self.command=='POST': result=core.seed_demo()
            elif path=='/api/reset-demo' and self.command=='POST': result=core.reset_demo(data.get('confirm',''))
            elif path=='/api/import' and self.command=='POST': result=core.import_backup(data.get('data'))
            elif path=='/api/operations/run' and self.command=='POST': result=core.run_operation(data.get('kind','all'))
            elif path=='/api/connections/test' and self.command=='POST': result=core.test_connection(data.get('provider'))
            elif len(bits)==3 and bits[:2]==['api','import'] and self.command=='POST': result=core.import_csv(bits[2],data.get('csv',''))
            elif len(bits)==2 and bits[0]=='api' and self.command=='POST': result=core.create(bits[1],data)
            elif len(bits)==3 and bits[0]=='api' and self.command=='PATCH': result=core.update(bits[1],bits[2],data)
            elif len(bits)==4 and bits[0]=='api' and self.command=='POST':
                kind,entity_id,action=bits[1:]
                if kind=='strategies' and action=='activate': result=core.activate_strategy(entity_id,data.get('reason',''))
                elif kind=='facts' and action=='verify': result=core.verify_fact(entity_id,data.get('note',''))
                elif kind=='sources' and action=='sync': result=core.sync_source(entity_id)
                elif kind=='sources' and action=='extract': result=core.extract_source(entity_id)
                elif kind=='tasks' and action=='generate': result=core.generate_task(entity_id)
                elif kind=='tasks' and action=='transition': result=core.transition_task(entity_id,data)
                elif kind=='changes' and action=='review': result=core.review_change(entity_id,data)
                else: raise DomainError('接口不存在','not_found',404)
            else: raise DomainError('接口不存在','not_found',404)
            self._json(200,result)
        except DomainError as exc: self._json(exc.status,error={'code':exc.code,'message':str(exc)})
        except (BrokenPipeError,ConnectionResetError): pass
        except Exception:
            self._json(500,error={'code':'internal_error','message':'操作未完成，请检查输入或重试；系统不会将此操作视为成功。'})


def main(argv=None):
    parser=argparse.ArgumentParser(description='GEO PC 工作台，资料保存到本机')
    parser.add_argument('--host',default='127.0.0.1')
    parser.add_argument('--port',type=int,default=8765)
    parser.add_argument('--data-dir',default=os.environ.get('GEO_DATA_DIR',str(Path.home()/'GEO-System'/'data')))
    parser.add_argument('--open',action='store_true',help='启动后打开默认浏览器')
    args=parser.parse_args(argv)
    if args.host not in ('127.0.0.1','localhost','::1') and os.environ.get('GEO_PREVIEW_MODE')!='1':
        parser.error('默认仅允许本机地址；受控预览需显式设置 GEO_PREVIEW_MODE=1')
    if args.port<0 or args.port>65535: parser.error('端口无效')
    core=Core(args.data_dir)
    try:
        server=GEOHTTPServer((args.host,args.port),core)
    except OSError as exc:
        core.close();parser.exit(1,'工作台启动失败：端口可能已被占用。请使用 --port 指定其他端口。\n')
    core.start_scheduler()
    url=f'http://127.0.0.1:{server.server_port}'
    print(f'GEO 工作台已启动：{url}',flush=True)
    print('资料保存在本机。关闭此窗口后，后台定时任务也会停止。',flush=True)
    if args.open: threading.Timer(0.7,lambda:webbrowser.open(url)).start()
    def shutdown(signum,frame): threading.Thread(target=server.shutdown,daemon=True).start()
    signal.signal(signal.SIGTERM,shutdown)
    try: server.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt: pass
    finally: server.server_close();core.close()
    return 0

if __name__=='__main__': raise SystemExit(main())
