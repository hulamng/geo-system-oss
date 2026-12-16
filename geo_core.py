"""Persistent GEO operating system. Standard-library-only domain and job engine."""
from __future__ import annotations
import csv
import hashlib
import io
import json
import math
import os
import re
import secrets
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import urlparse

SCHEMA_VERSION = 1
KINDS = ('strategies','facts','sources','questions','tasks','observations','changes','leads','runs','audit')
EDITABLE = {'strategies','facts','sources','questions','tasks','observations','changes','leads'}

def now():
    return datetime.now(timezone.utc).isoformat(timespec='microseconds')

def uid(prefix=''):
    return prefix + uuid.uuid4().hex[:16]

def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True).encode()).hexdigest()

class DomainError(Exception):
    def __init__(self, message, code='validation_error', status=400):
        super().__init__(message)
        self.code, self.status = code, status

def text(value, name='', limit=100000):
    if not isinstance(value, str):
        raise DomainError(f'{name or "字段"}应为文字')
    if len(value) > limit:
        raise DomainError(f'{name or "字段"}超过长度限制')
    return value.strip()

def web_url(value, required=False):
    value = text(value, '网址', 4096)
    if not value and not required:
        return ''
    parsed = urlparse(value)
    if parsed.scheme not in ('http','https') or not parsed.hostname or parsed.username or parsed.password:
        raise DomainError('请填写完整的 http 或 https 网址，不得包含账号密码')
    return value

def date_value(value):
    value = text(value, '日期', 100)
    if not value:
        return ''
    try:
        datetime.fromisoformat(value.replace('Z','+00:00'))
    except ValueError:
        raise DomainError('日期格式无效，请使用 ISO 日期或时间')
    return value

def expired(value):
    if not value:
        return False
    dt = datetime.fromisoformat(value.replace('Z','+00:00'))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt < datetime.now(timezone.utc)

def validate_json_values(value, depth=0):
    """Reject corrupt nested JSON before it can enter durable workspace storage."""
    if depth > 80: raise DomainError('JSON 层级过深')
    if isinstance(value,float) and not math.isfinite(value): raise DomainError('JSON 不允许非有限数字')
    if isinstance(value,dict):
        for key,child in value.items():
            if not isinstance(key,str): raise DomainError('JSON 对象字段名称必须为文字')
            validate_json_values(child,depth+1)
    elif isinstance(value,list):
        for child in value: validate_json_values(child,depth+1)
    elif value is not None and not isinstance(value,(str,bool,int,float)):
        raise DomainError('JSON 数据类型无效')

class Core:
    def __init__(self, data_dir, *, model_generator=None):
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        try: self.data_dir.chmod(0o700)
        except OSError: pass
        self.db_path = self.data_dir / 'geo.sqlite3'
        self.db = sqlite3.connect(self.db_path, check_same_thread=False)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.execute('CREATE TABLE IF NOT EXISTS entities(kind TEXT NOT NULL,id TEXT NOT NULL,data TEXT NOT NULL,PRIMARY KEY(kind,id))')
        self.db.execute('CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL)')
        self.db.commit()
        self.lock = threading.RLock()
        self.depth = 0
        self.csrf_token = secrets.token_urlsafe(32)
        self.model_generator = model_generator
        self.stop_event = threading.Event()
        self.job_lock = threading.Lock()
        self.scheduler_thread = None
        with self.tx():
            if self._meta('workspace') is None:
                self._set_meta('workspace', self.default_workspace())
            if self._meta('settings') is None:
                self._set_meta('settings', self.default_settings())
            self._set_meta('schema_version', SCHEMA_VERSION)

    @staticmethod
    def default_workspace():
        return {'id':'local','name':'GEO 工作台','company':'','website':'','operator':'市场负责人','mode':'solo',
                'industry':'具身智能与灵巧手','market':'待确认','language':'中文','goal':'获得合格产品评估机会',
                'onboarded':False,'demo':False}

    @staticmethod
    def default_settings():
        return {'automation_enabled':False,'interval_minutes':60,'timezone':'America/Los_Angeles',
                'model':{'enabled':False,'endpoint':'https://api.openai.com/v1','model':''},
                'feishu':{'binary':''}}

    @contextmanager
    def tx(self):
        with self.lock:
            outer = self.depth == 0
            self.depth += 1
            try:
                yield
                if outer:
                    self.db.commit()
            except Exception:
                if outer:
                    self.db.rollback()
                raise
            finally:
                self.depth -= 1

    def close(self):
        self.stop_event.set()
        if self.scheduler_thread:
            self.scheduler_thread.join(timeout=2)
        with self.lock:
            self.db.close()

    def _meta(self, key):
        row = self.db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone()
        return json.loads(row[0]) if row else None

    def _set_meta(self, key, value):
        self.db.execute('INSERT OR REPLACE INTO meta(key,value) VALUES (?,?)',(key,json.dumps(value,ensure_ascii=False,allow_nan=False)))

    def _list(self, kind):
        values = [json.loads(r[0]) for r in self.db.execute('SELECT data FROM entities WHERE kind=?',(kind,))]
        return sorted(values, key=lambda x:(x.get('created_at',''),x['id']), reverse=True)

    def _get(self, kind, entity_id, required=True):
        row = self.db.execute('SELECT data FROM entities WHERE kind=? AND id=?',(kind,entity_id)).fetchone()
        if not row and required:
            raise DomainError('记录不存在或已经移除','not_found',404)
        return json.loads(row[0]) if row else None

    def _put(self, kind, value):
        self.db.execute('INSERT OR REPLACE INTO entities(kind,id,data) VALUES (?,?,?)',
                        (kind,value['id'],json.dumps(value,ensure_ascii=False,allow_nan=False)))
        return value

    def _audit(self, action, kind='', entity_id='', details=None):
        event = {'id':uid('audit_'),'created_at':now(),'actor':self._meta('workspace')['operator'],
                 'action':action,'entity_type':kind,'entity_id':entity_id,'details':details or {}}
        self._put('audit',event)

    def _new(self, kind, data):
        stamp=now()
        value={'id':uid(kind.rstrip('s')+'_'),'created_at':stamp,'updated_at':stamp,**data}
        return self._put(kind,value)

    def _change(self, change_type, title, description='', *, source_id='', fact_ids=None, task_ids=None, impact='review'):
        facts, tasks = fact_ids or [], task_ids or []
        fp=digest([change_type,source_id,sorted(facts),sorted(tasks),title])
        for existing in self._list('changes'):
            if existing.get('fingerprint')==fp and existing['status']=='open':
                return existing
        return self._new('changes',{'type':change_type,'title':title,'description':description,'impact':impact,
                                  'source_id':source_id,'fact_ids':facts,'task_ids':tasks,'status':'open','fingerprint':fp})

    def get(self, kind, entity_id):
        with self.tx(): return self._get(kind,entity_id)

    def _refs(self, kind, values):
        if not isinstance(values,list) or len(values)>300 or any(not isinstance(x,str) for x in values):
            raise DomainError('关联记录必须为 ID 列表')
        unique=list(dict.fromkeys(values))
        for value in unique:
            self._get(kind,value)
        return unique

    def _enum(self, value, values, name):
        if value not in values:
            raise DomainError(f'{name}不在允许范围内')
        return value

    def _number(self, value, name, minimum=0, maximum=1000000000000, integer=False):
        if isinstance(value,bool) or not isinstance(value,(int,float)) or not math.isfinite(value) or value<minimum or value>maximum:
            raise DomainError(f'{name}必须在 {minimum} 至 {maximum} 范围内')
        if integer and int(value)!=value:
            raise DomainError(f'{name}必须为整数')
        return int(value) if integer else value

    def _boolean(self,value,name):
        if not isinstance(value,bool): raise DomainError(f'{name}必须为 true 或 false')
        return value

    def _validate(self,kind,data,old=None,*,restoring=False):
        if not isinstance(data,dict): raise DomainError('输入必须为 JSON 对象')
        old=old or {}
        out={}
        strings={
            'strategies':('title','audience','market','language','goal','positioning'),
            'facts':('title','category','statement','product','version','evidence','owner'),
            'sources':('title','content','url','table_id'),
            'questions':('text','audience','language'),
            'tasks':('title','owner','body','published_url','brief'),
            'observations':('platform','mode','answer','language','region','page_url','notes'),
            'changes':('type','title','description','impact'),
            'leads':('organization','need','source_detail','owner','notes')
        }
        for name in strings.get(kind,()):
            if name in data: out[name]=text(data[name],name,500000 if name in ('content','body','answer') else 100000)
        for name in ('expires_at','due_at','observed_at'):
            if name in data: out[name]=date_value(data[name])
        if 'url' in out and out['url']: out['url']=web_url(out['url'])
        for name in ('published_url','page_url'):
            if name in out and out[name]: out[name]=web_url(out[name])
        if kind=='strategies':
            for name in ('focus_topics','channels'):
                if name in data:
                    if not isinstance(data[name],list) or len(data[name])>100: raise DomainError(f'{name}应为列表')
                    out[name]=[text(x,name,1000) for x in data[name] if x]
            if 'status' in data and data['status'] not in ('draft',old.get('status')) and not restoring:
                raise DomainError('请使用激活动作发布策略版本')
        if kind=='facts':
            if 'status' in data:
                self._enum(data['status'],('pending','verified','internal','planned','expired'),'事实状态')
                if data['status']=='verified' and not restoring and old.get('status')!='verified':
                    raise DomainError('请先保存事实，再使用核实动作')
                out['status']=data['status']
            if 'visibility' in data: out['visibility']=self._enum(data['visibility'],('public','internal'),'公开范围')
            if 'source_id' in data:
                out['source_id']=text(data['source_id'],'来源 ID',200)
                if out['source_id']: self._get('sources',out['source_id'])
        if kind=='sources':
            if 'type' in data: out['type']=self._enum(data['type'],('manual','feishu_doc','feishu_bitable'),'来源类型')
            if 'approved_for_public' in data: out['approved_for_public']=self._boolean(data['approved_for_public'],'来源公开许可')
        if kind=='questions':
            if 'intent' in data: out['intent']=self._enum(data['intent'],('awareness','selection','integration','evaluation'),'问题意图')
            for name in ('active','branded'):
                if name in data: out[name]=self._boolean(data[name],name)
            if 'weight' in data: out['weight']=self._number(data['weight'],'权重',0.001,1000)
        if kind in ('questions','tasks') and 'priority' in data:
            out['priority']=self._number(data['priority'],'优先级',1,5,True)
        if kind=='tasks':
            if 'type' in data: out['type']=self._enum(data['type'],('content','evidence','technical','review'),'任务类型')
            for field,kind_ref in (('fact_ids','facts'),('question_ids','questions')):
                if field in data: out[field]=self._refs(kind_ref,data[field])
            if 'strategy_id' in data:
                out['strategy_id']=text(data['strategy_id'],'策略 ID',200)
                if out['strategy_id']: self._get('strategies',out['strategy_id'])
            if 'status' in data and data['status']!=old.get('status','todo') and not restoring:
                raise DomainError('任务状态请通过审核动作变更')
        if kind=='leads':
            if 'source_type' in data: out['source_type']=self._enum(data['source_type'],('tracked','self_reported','unknown'),'线索来源')
            if 'stage' in data: out['stage']=self._enum(data['stage'],('new','qualified','evaluation','won','lost'),'线索阶段')
        if kind=='observations':
            for name,options in (
                ('source_type',('consumer','api','official')),
                ('status',('valid','failed','no_ai')),
                ('accuracy',('correct','incorrect','unknown'))):
                if name in data: out[name]=self._enum(data[name],options,name)
            if 'question_id' in data:
                out['question_id']=text(data['question_id'],'问题 ID',200)
                if out['question_id']: self._get('questions',out['question_id'])
            if 'citations' in data:
                if not isinstance(data['citations'],list) or len(data['citations'])>100: raise DomainError('引用应为 URL 列表')
                out['citations']=[web_url(x,True) for x in data['citations']]
            for name in ('brand_mentioned','owned_cited','recommended'):
                if name in data: out[name]=self._boolean(data[name],name)
            for name in ('impressions','clicks','citation_count','qualified_leads'):
                if name in data: out[name]=self._number(data[name],name,0,1000000000000,True)
        merged={**old,**out}
        required={'strategies':'title','facts':'title','sources':'title','questions':'text','tasks':'title','observations':'platform','changes':'title','leads':'organization'}
        if not merged.get(required[kind]): raise DomainError(f'请填写{required[kind]}')
        if kind=='facts' and not merged.get('statement'): raise DomainError('请填写事实声明')
        if kind=='observations':
            if merged.get('source_type','consumer')!='official':
                if not merged.get('question_id'): raise DomainError('回答样本必须关联客户问题')
                if merged.get('status','valid')=='valid' and not merged.get('answer'): raise DomainError('有效回答必须保留原文')
            elif merged.get('clicks',0)>merged.get('impressions',0) and 'impressions' in merged:
                raise DomainError('点击数不能超过对应展示数')
        return out

    def create(self,kind,data):
        if kind not in EDITABLE: raise DomainError('不支持此记录类型')
        with self.tx():
            values=self._validate(kind,data)
            defaults={
                'strategies':{'version':max([s['version'] for s in self._list('strategies')]+[0])+1,'status':'draft','audience':'','market':'','language':'中文','goal':'','positioning':'','focus_topics':[],'channels':[],'approved_at':''},
                'facts':{'category':'产品参数','product':'','version':'','status':'pending','visibility':'public','source_id':'','evidence':'','owner':self._meta('workspace')['operator'],'expires_at':'','revision':1},
                'sources':{'type':'manual','url':'','content':'','revision':1,'last_synced_at':'','sync_status':'local','approved_for_public':False,'table_id':''},
                'questions':{'intent':'selection','audience':'','language':'中文','branded':False,'priority':3,'weight':1,'active':True},
                'tasks':{'type':'content','question_ids':[],'fact_ids':[],'strategy_id':'','status':'todo','owner':self._meta('workspace')['operator'],'due_at':'','priority':3,'body':'','claim_revisions':{},'technical_approval':None,'marketing_approval':None,'content_revision':1,'published_url':'','brief':''},
                'observations':{'question_id':'','mode':'搜索','source_type':'consumer','answer':'','citations':[],'status':'valid','brand_mentioned':False,'owned_cited':False,'recommended':False,'accuracy':'unknown','language':'中文','region':'未知','observed_at':now()},
                'leads':{'need':'','source_type':'unknown','source_detail':'','stage':'new','owner':self._meta('workspace')['operator'],'notes':''},
                'changes':{'type':'market','description':'','impact':'review','source_id':'','fact_ids':[],'task_ids':[],'status':'open'}
            }[kind]
            prepared={**defaults,**values}
            if kind=='observations':
                if prepared['source_type']=='official' and not values.get('observed_at'): raise DomainError('官方报告必须填写其数据日期或期间标识时间，避免重复累计')
                fingerprint=digest(prepared)
                duplicate=next((item for item in self._list('observations') if item.get('fingerprint')==fingerprint),None)
                if duplicate: return duplicate
                prepared['fingerprint']=fingerprint
            value=self._new(kind,prepared)
            if kind=='sources': value['content_hash']=digest(value['content']); self._put(kind,value)
            self._audit('create',kind,value['id'])
            return value

    def update(self,kind,entity_id,data):
        if kind not in EDITABLE or kind=='observations': raise DomainError('该记录不可直接修改')
        with self.tx():
            old=self._get(kind,entity_id)
            if kind=='strategies' and old['status']!='draft': raise DomainError('已生效策略不可覆盖，请新建一个版本')
            vals=self._validate(kind,data,old)
            if all(old.get(k)==v for k,v in vals.items()): return old
            new={**old,**vals,'updated_at':now()}
            if kind=='facts':
                new['revision']=old['revision']+1
                if old['status']=='verified' or new.get('status')=='verified': new['status']='pending'
                new.pop('verified_at',None); new.pop('verified_by',None)
                self._put(kind,new)
                affected=self._invalidate_tasks(fact_id=entity_id,reason='事实内容已变化，需要重新核实')
                self._change('fact','事实已更新：'+new['title'], '关联内容需要按新的事实版本重新审阅。',fact_ids=[entity_id],task_ids=affected)
            elif kind=='sources':
                changed=any(new.get(k)!=old.get(k) for k in ('content','url','type','table_id','approved_for_public'))
                new['revision']=old.get('revision',0)+1
                new['content_hash']=digest(new['content'])
                if any(new.get(k)!=old.get(k) for k in ('url','type','table_id')):
                    new.update(last_synced_at='',remote_revision='',sync_status='local' if new['type']=='manual' else 'pending',last_sync_error='')
                if changed:
                    self._source_changed(new)
                self._put(kind,new)
            elif kind=='tasks':
                material=any(new.get(k)!=old.get(k) for k in ('title','type','body','fact_ids','question_ids','strategy_id','brief'))
                if material:
                    new['content_revision']=old['content_revision']+1
                    new['technical_approval']=None; new['marketing_approval']=None
                    if old['status']=='published': new['previous_publication_url']=old.get('published_url','')
                    new['status']='draft' if new.get('body') else 'todo'
                    new['claim_revisions']={}
                self._put(kind,new)
            else:
                self._put(kind,new)
            self._audit('update',kind,entity_id,{'fields':list(vals)})
            return new

    def _invalidate_tasks(self,*,fact_id=None,strategy_id=None,reason=''):
        affected=[]
        for task in self._list('tasks'):
            if (fact_id and fact_id in task['fact_ids']) or (strategy_id and task['strategy_id']==strategy_id):
                if task['status']=='published': task['previous_publication_url']=task.get('published_url','')
                task.update(status='blocked',technical_approval=None,marketing_approval=None,blocked_reason=reason,updated_at=now())
                self._put('tasks',task); affected.append(task['id'])
        return affected

    def _source_changed(self,source):
        affected_facts=[]; affected_tasks=[]
        for fact in self._list('facts'):
            if fact.get('source_id')==source['id']:
                fact.update(status='pending',revision=fact['revision']+1,updated_at=now())
                fact.pop('verified_at',None); fact.pop('verified_by',None)
                self._put('facts',fact); affected_facts.append(fact['id'])
                affected_tasks.extend(self._invalidate_tasks(fact_id=fact['id'],reason='来源资料变化，需要重新核实事实'))
        self._change('source','来源资料已变化：'+source['title'],'请检查变化对事实和内容的影响；系统没有自动修改策略。',
                     source_id=source['id'],fact_ids=affected_facts,task_ids=list(dict.fromkeys(affected_tasks)))

    def update_workspace(self,data):
        if not isinstance(data,dict): raise DomainError('输入应为对象')
        with self.tx():
            item=self._meta('workspace')
            for name in ('name','company','website','operator','industry','market','language','goal'):
                if name in data: item[name]=text(data[name],name,2000)
            if item['website']: item['website']=web_url(item['website'])
            if not item['operator']: raise DomainError('请填写负责人')
            if 'onboarded' in data: item['onboarded']=self._boolean(data['onboarded'],'完成设置')
            self._set_meta('workspace',item); self._audit('workspace_update',details={'fields':list(data)})
            return item

    def update_settings(self,data):
        if not isinstance(data,dict): raise DomainError('设置应为对象')
        with self.tx():
            settings=self._meta('settings')
            if 'automation_enabled' in data: settings['automation_enabled']=self._boolean(data['automation_enabled'],'自动化开关')
            if 'interval_minutes' in data: settings['interval_minutes']=self._number(data['interval_minutes'],'间隔分钟',1,10080,True)
            if 'timezone' in data:
                try:
                    from zoneinfo import ZoneInfo
                    ZoneInfo(text(data['timezone'],'时区',100))
                except Exception: raise DomainError('请输入有效 IANA 时区，例如 Asia/Shanghai')
                settings['timezone']=data['timezone']
            for field in ('model','feishu'):
                if field in data:
                    if not isinstance(data[field],dict): raise DomainError('连接设置应为对象')
                    previous=dict(settings[field])
                    allowed=('enabled','endpoint','model') if field=='model' else ('binary',)
                    for key in allowed:
                        if key not in data[field]: continue
                        value=data[field][key]
                        if key=='enabled': value=self._boolean(value,key)
                        else: value=text(value,key,4096)
                        if key=='endpoint' and value: value=web_url(value,True)
                        settings[field][key]=value
                    if previous!=settings[field]:
                        self.db.execute('DELETE FROM meta WHERE key=?',('connection_'+field,))
            self._set_meta('settings',settings); self._audit('settings_update',details={'fields':list(data)})
            return self.public_settings(settings)

    def public_settings(self,settings=None):
        settings=json.loads(json.dumps(settings or self._meta('settings')))
        settings['model']['configured']=bool(os.environ.get('GEO_MODEL_API_KEY') and settings['model'].get('endpoint') and settings['model'].get('model'))
        settings['feishu']['configured']=self._meta('connection_feishu') is not None and self._meta('connection_feishu').get('status') in ('connected','ready','authenticated')
        return settings

    def verify_fact(self,entity_id,note=''):
        with self.tx():
            fact=self._get('facts',entity_id)
            if not fact.get('evidence'): raise DomainError('核实前请填写具体证据和测试条件')
            if fact.get('source_id'):
                source=self._get('sources',fact['source_id'])
                if fact['visibility']=='public' and not source.get('approved_for_public'):
                    raise DomainError('该来源尚未获准公开，请先确认来源的公开许可')
            if expired(fact.get('expires_at','')): raise DomainError('证据已经过期，请更新有效期或依据')
            fact.update(status='verified',verified_at=now(),verified_by=self._meta('workspace')['operator'],verification_note=text(note,'核实说明',10000),updated_at=now())
            self._put('facts',fact); self._audit('verify','facts',entity_id,{'revision':fact['revision']})
            return fact

    def activate_strategy(self,entity_id,reason=''):
        with self.tx():
            strategy=self._get('strategies',entity_id)
            if strategy['status']=='active': return strategy
            if strategy['status']!='draft': raise DomainError('已归档策略不能直接重新激活，请创建新版本')
            if not strategy.get('goal') or not strategy.get('audience'):
                raise DomainError('激活前请填写业务目标与目标客户')
            affected=[]
            for old in self._list('strategies'):
                if old['status']=='active':
                    old['status']='archived';old['updated_at']=now();self._put('strategies',old)
                    affected.extend(self._invalidate_tasks(strategy_id=old['id'],reason='策略已更新，请确认内容与新策略一致'))
            strategy.update(status='active',approved_at=now(),approved_by=self._meta('workspace')['operator'],activation_reason=text(reason,'调整原因',10000),updated_at=now())
            self._put('strategies',strategy)
            self._change('strategy',f'策略 v{strategy["version"]} 已生效',reason or '请检查相关客户问题、资料与内容任务是否需要调整。',task_ids=affected,impact='strategy')
            self._audit('activate','strategies',entity_id,{'version':strategy['version'],'affected_tasks':len(affected)})
            return strategy

    def _task_evidence(self,task):
        facts=[self._get('facts',x) for x in task['fact_ids']]
        if task['type']=='content' and not facts: raise DomainError('内容任务需要关联至少一条已核实、可公开的事实')
        for fact in facts:
            if fact['status']!='verified' or fact['visibility']!='public' or expired(fact.get('expires_at','')):
                raise DomainError('存在未核实、内部专用或过期事实：'+fact['title'])
            if fact.get('source_id') and not self._get('sources',fact['source_id']).get('approved_for_public'):
                raise DomainError('事实所用来源尚未获准公开：'+fact['title'])
        if task.get('strategy_id'):
            strategy=self._get('strategies',task['strategy_id'])
            if strategy['status']!='active': raise DomainError('请关联当前生效的策略版本')
        else:
            strategy=next((s for s in self._list('strategies') if s['status']=='active'),None)
            if task['type']=='content' and not strategy: raise DomainError('请先激活策略再创建内容')
        return facts,strategy

    def generate_task(self,entity_id):
        with self.tx():
            task=self._get('tasks',entity_id)
            facts,strategy=self._task_evidence(task)
            settings=self._meta('settings')['model']
            original_revision=task['content_revision']
            questions=[self._get('questions',q)['text'] for q in task['question_ids']]
        if settings.get('enabled'):
            try:
                if self.model_generator: generator=self.model_generator
                else:
                    from adapters.model import generate_draft
                    generator=generate_draft
                body=generator(task,facts,strategy,settings)
                body=text(body,'模型草稿',500000)
                if not body: raise ValueError('empty')
            except DomainError: raise
            except Exception as exc:
                raise DomainError('模型草稿生成失败，请检查模型连接或暂时关闭模型，使用结构化草稿。','model_error',502) from exc
            method='model'
        else:
            company=self._meta('workspace')['company'] or '本公司'
            lines=['# '+task['title'],'','生成方式：结构化模板草稿（未调用语言模型）。发布前请审阅。','','## 客户需要做的判断']
            lines.extend('- '+q for q in questions)
            if not questions: lines.append(task.get('brief') or '请补充本内容服务的客户问题。')
            lines.extend(['','## 已核实的产品事实'])
            for fact in facts:
                lines.extend(['',f'### {fact["title"]}',fact['statement'],
                              f'依据：{fact["evidence"]}',f'事实引用：[{fact["id"]}]，修订 {fact["revision"]}；适用版本：{fact.get("version") or "见证据"}'])
            lines.extend(['','## 适用范围与限制','仅适用于上述证据明确覆盖的型号、版本及条件。尚未验证的能力不作承诺。','','## 下一步',f'如需评估 {company} 的方案，请说明目标任务、已有设备和需要验证的条件。'])
            body='\n'.join(lines);method='structured'
        with self.tx():
            current=self._get('tasks',entity_id)
            if current['content_revision']!=original_revision: raise DomainError('生成期间任务被修改，请重新生成','conflict',409)
            for fact in facts:
                latest=self._get('facts',fact['id'])
                if latest['revision']!=fact['revision'] or latest['status']!='verified': raise DomainError('生成期间事实已变化，请重新生成','conflict',409)
            if strategy and self._get('strategies',strategy['id'])['status']!='active': raise DomainError('生成期间策略已变化，请重新生成','conflict',409)
            current.update(body=body,status='draft',strategy_id=strategy['id'] if strategy else '',
                           claim_revisions={f['id']:f['revision'] for f in facts},technical_approval=None,marketing_approval=None,
                           content_revision=current['content_revision']+1,generation_method=method,updated_at=now())
            current.pop('blocked_reason',None)
            self._put('tasks',current);self._audit('generate','tasks',entity_id,{'method':method})
            return current

    def transition_task(self,entity_id,data):
        action=data.get('action')
        note=text(data.get('note',''),'审核说明',10000)
        with self.tx():
            task=self._get('tasks',entity_id)
            if action=='reopen':
                task.update(status='draft' if task['body'] else 'todo',technical_approval=None,marketing_approval=None,updated_at=now())
                self._put('tasks',task);self._audit('reopen','tasks',entity_id,{'note':note});return task
            if action=='complete':
                if task['type']=='content': raise DomainError('公开内容请完成双职责审核并登记发布网址')
                if not task.get('body') and not note: raise DomainError('请填写任务结果或完成说明')
                task.update(status='completed',completed_at=now(),completion_note=note,technical_approval=None,marketing_approval=None,updated_at=now())
                self._put('tasks',task);self._audit('complete','tasks',entity_id,{'note':note});return task
            if action=='publish' and task['type']!='content':
                raise DomainError('研究、补证和技术任务不能登记公开发布；请先转换为内容任务并重新审核')
            facts,strategy=self._task_evidence(task)
            if not task.get('body'): raise DomainError('请先生成或填写草稿')
            revisions={f['id']:f['revision'] for f in facts}
            if strategy and not task.get('strategy_id'): task['strategy_id']=strategy['id']
            signature=digest([task['body'],task['title'],task['content_revision'],revisions,task.get('strategy_id')])
            stamp={'actor':self._meta('workspace')['operator'],'at':now(),'note':note,'signature':signature}
            if action=='submit':
                if task['status'] not in ('todo','draft','blocked'): raise DomainError('当前任务状态不能提交审核')
                task.update(status='technical_review',claim_revisions=revisions,technical_approval=None,marketing_approval=None)
                task.pop('blocked_reason',None)
            elif action=='technical_approve':
                if task['status']!='technical_review': raise DomainError('任务尚未进入技术审核')
                task.update(status='marketing_review',technical_approval={**stamp,'role':'technical'},claim_revisions=revisions)
            elif action=='marketing_approve':
                if task['status']!='marketing_review' or not task.get('technical_approval'): raise DomainError('请先完成技术审核')
                if task['technical_approval']['signature']!=signature: raise DomainError('内容或事实变化，技术审核已失效')
                task.update(status='approved',marketing_approval={**stamp,'role':'marketing'})
            elif action=='publish':
                if task['status']!='approved': raise DomainError('请完成技术和市场审核后再登记发布')
                if any(not task.get(k) or task[k].get('signature')!=signature for k in ('technical_approval','marketing_approval')):
                    raise DomainError('审核版本已失效，请重新审核')
                task.update(status='published',published_url=web_url(data.get('published_url',''),True),published_at=now())
            else: raise DomainError('未知审核动作')
            task['updated_at']=now();self._put('tasks',task);self._audit(action,'tasks',entity_id,{'note':note,'content_revision':task['content_revision']})
            return task

    def review_change(self,entity_id,data):
        with self.tx():
            change=self._get('changes',entity_id)
            if change['status']=='reviewed': return change
            action=data.get('action','acknowledge')
            if action not in ('acknowledge','create_task'): raise DomainError('未知处理方式')
            if action=='create_task':
                task=self.create('tasks',{'title':'处理变化：'+change['title'],'type':'review','brief':change['description'],'fact_ids':change.get('fact_ids',[])})
                change['resolution_task_id']=task['id']
            change.update(status='reviewed',reviewed_at=now(),reviewed_by=self._meta('workspace')['operator'],review_note=text(data.get('note',''),'处理说明',10000))
            self._put('changes',change);self._audit('review_change','changes',entity_id,{'action':action});return change

    def test_connection(self,provider):
        if provider not in ('feishu','model'): raise DomainError('未知连接类型')
        with self.tx(): settings=self._meta('settings')
        try:
            if provider=='feishu':
                from adapters.feishu import FeishuAdapter
                result=FeishuAdapter(binary=settings['feishu'].get('binary') or None).status()
            else:
                from adapters.model import status
                result=status(settings['model'])
            if not isinstance(result,dict): raise ValueError('invalid connection result')
        except ImportError:
            result={'status':'unconfigured','message':'连接适配器尚不可用'}
        except Exception:
            result={'status':'error','message':'连接检查失败；请在本机检查配置和权限，凭据不会写入日志。'}
        safe={k:v for k,v in result.items() if k in ('status','message','version','configured','authenticated','connected','binary','available','installed','network_verified','read_only','identity')}
        if 'status' not in safe:
            safe['status']='connected' if safe.get('authenticated') or safe.get('connected') else 'unconfigured'
        safe['checked_at']=now()
        with self.tx(): self._set_meta('connection_'+provider,safe);self._audit('connection_test',details={'provider':provider,'status':safe['status']})
        return safe

    def extract_source(self,entity_id):
        with self.tx():
            source=self._get('sources',entity_id)
            if not source.get('content','').strip(): raise DomainError('来源中还没有可整理的文字，请先输入或同步资料')
            paragraphs=[p.strip() for p in re.split(r'\n\s*\n',source['content']) if p.strip()]
            chunks=[]
            for paragraph in paragraphs:
                if len(paragraph)<=10000: chunks.append(paragraph)
                else:
                    chunks.extend(paragraph[i:i+10000] for i in range(0,len(paragraph),10000))
            if len(chunks)>200: raise DomainError('来源段落超过 200 个，请先按主题拆分资料，再生成候选事实')
            existing={digest([f.get('source_id'),f['statement']]) for f in self._list('facts')}
            ids=[];skipped=0
            for index,paragraph in enumerate(chunks,1):
                key=digest([entity_id,paragraph])
                if key in existing: skipped+=1;continue
                fact=self.create('facts',{'title':'待核实：'+paragraph.replace('\n',' ')[:55],
                    'statement':paragraph,'category':'来源候选','status':'pending','visibility':'internal',
                    'source_id':entity_id,'evidence':f'原文分段摘取，尚未进行事实核实。来源：{source["title"]}，资料修订 {source["revision"]}，段落 {index}。'})
                fact['extraction_key']=key;self._put('facts',fact);ids.append(fact['id']);existing.add(key)
            self._audit('source_extract','sources',entity_id,{'created':len(ids),'skipped':skipped,'method':'paragraph_rules'})
            return {'created':len(ids),'skipped':skipped,'fact_ids':ids,'method':'paragraph_rules',
                    'message':'已按原文段落生成待核实、仅内部的候选事实；这不是模型理解或事实核实。'}

    def sync_source(self,entity_id):
        with self.tx():
            source=self._get('sources',entity_id);settings=self._meta('settings')
            revision=source['revision']
        if source['type']=='manual': raise DomainError('手动资料无需飞书同步，请直接编辑资料内容')
        try:
            from adapters.feishu import FeishuAdapter, AdapterError
            adapter=FeishuAdapter(binary=settings['feishu'].get('binary') or None)
            if source['type']=='feishu_doc': result=adapter.read_document(source['url'])
            else: result=adapter.read_bitable(source['url'],table_id=source.get('table_id') or None)
            content=text(result.get('content',''),'飞书资料',500000)
        except Exception as exc:
            try:
                from adapters.feishu import AdapterError
                known=isinstance(exc,(AdapterError,DomainError))
            except ImportError: known=False
            message=str(exc) if known else '飞书同步未完成，请检查 CLI 登录、资料权限及网址。'
            code=exc.code if known else 'sync_error'
            with self.tx():
                current=self._get('sources',entity_id);current.update(sync_status='error',last_sync_error=message,updated_at=now())
                self._put('sources',current);self._audit('source_sync_failed','sources',entity_id,{'code':code})
            status=exc.status if isinstance(exc,DomainError) else (409 if code=='snapshot_changed' else 502)
            raise DomainError(message,code,status) from exc
        with self.tx():
            current=self._get('sources',entity_id)
            if current['revision']!=revision: raise DomainError('同步期间资料已被修改，请重新同步','conflict',409)
            changed=current['content']!=content
            current.update(content=content,content_hash=digest(content),remote_revision=str(result.get('revision','')),
                           last_synced_at=now(),sync_status='synced',last_sync_error='',updated_at=now())
            if changed:
                current['revision']+=1;self._source_changed(current)
            self._put('sources',current);self._audit('source_sync','sources',entity_id,{'changed':changed})
            return current

    def metrics(self,state=None):
        if state is None:
            with self.tx(): state={k:self._list(k) for k in KINDS}
        facts,tasks,obs=state['facts'],state['tasks'],state['observations']
        metrics={'fact_verified':sum(f['status']=='verified' for f in facts),'fact_total':len(facts),
                 'tasks_open':sum(t['status'] not in ('published','completed') for t in tasks),'tasks_review':sum(t['status'] in ('technical_review','marketing_review') for t in tasks),
                 'changes_open':sum(c['status']=='open' for c in state['changes']),
                 'observations_valid':sum(o['status']=='valid' and o['source_type']!='official' for o in obs),
                 'observations_failed':sum(o['status']=='failed' for o in obs),'questions_total':len(state['questions']),
                 'leads_total':len(state.get('leads',[])),
                 'leads_qualified':sum(x['stage']=='qualified' for x in state.get('leads',[])),
                 'leads_evaluation':sum(x['stage']=='evaluation' for x in state.get('leads',[])),
                 'leads_won':sum(x['stage']=='won' for x in state.get('leads',[])),
                 'sources_total':len(state['sources']),'tasks_published':sum(t['status']=='published' for t in tasks),
                 'by_source':{},'measurement_groups':[],'official':[]}
        for source_type in ('consumer','api','official'):
            selected=[o for o in obs if o['source_type']==source_type]
            metrics['by_source'][source_type]={status:sum(o['status']==status for o in selected) for status in ('valid','failed','no_ai')}
        keys=set((o['source_type'],o['platform'],o.get('mode',''),o.get('language',''),o.get('region','')) for o in obs if o['source_type']!='official')
        for source_type,platform,mode,language,region in sorted(keys):
            selected=[o for o in obs if (o['source_type'],o['platform'],o.get('mode',''),o.get('language',''),o.get('region',''))==(source_type,platform,mode,language,region)]
            for branded in (False,True):
                questions=[q for q in state['questions'] if q['active'] and q['branded']==branded and (not language or q['language']==language)]
                if not questions: continue
                qids={q['id'] for q in questions}
                rows=[]
                for q in questions:
                    samples=[o for o in selected if o['question_id']==q['id'] and o['status']=='valid']
                    rows.append({'question_id':q['id'],'weight':q['weight'],'intent':q['intent'],'n':len(samples),
                                 'mention_rate':sum(o['brand_mentioned'] for o in samples)/len(samples) if samples else None,
                                 'citation_rate':sum(o['owned_cited'] for o in samples)/len(samples) if samples else None,
                                 'recommendation_rate':sum(o['recommended'] for o in samples)/len(samples) if samples else None})
                missing=[r['question_id'] for r in rows if not r['n']]
                total_weight=sum(r['weight'] for r in rows)
                group={'source_type':source_type,'platform':platform,'mode':mode,'language':language,'region':region,'branded':branded,
                       'question_count':len(questions),'covered_questions':len(rows)-len(missing),'missing_question_ids':missing,'questions':rows,
                       'valid':sum(r['n'] for r in rows),'failed':sum(o['status']=='failed' and o['question_id'] in qids for o in selected),
                       'no_ai':sum(o['status']=='no_ai' and o['question_id'] in qids for o in selected),'weighting':'fixed_question_weights'}
                for key in ('mention_rate','citation_rate'):
                    group[key]=None if missing else sum(r[key]*r['weight'] for r in rows)/total_weight
                selection=[r for r in rows if r['intent']=='selection']
                group['recommendation_question_count']=len(selection)
                group['recommendation_covered_questions']=sum(r['n']>0 for r in selection)
                group['recommendation_rate']=sum(r['recommendation_rate']*r['weight'] for r in selection)/sum(r['weight'] for r in selection) if selection and all(r['n'] for r in selection) else None
                metrics['measurement_groups'].append(group)
        official_groups={}
        for o in obs:
            if o['source_type']!='official' or o['status']!='valid': continue
            key=(o['platform'],o.get('mode',''))
            group=official_groups.setdefault(key,{'platform':key[0],'mode':key[1],'impressions':0,'clicks':0,'citation_count':0,'records':0})
            for name in ('impressions','clicks','citation_count'): group[name]+=o.get(name,0)
            group['records']+=1
        metrics['official']=list(official_groups.values())
        return metrics

    def state(self):
        with self.tx():
            result={k:self._list(k) for k in KINDS}
            result['audit']=result['audit'][:500];result['runs']=result['runs'][:100]
            result['workspace']=self._meta('workspace');result['settings']=self.public_settings();result['csrf_token']=self.csrf_token
            result['connections']={
                'feishu':self._meta('connection_feishu') or {'status':'unconfigured','message':'尚未检测飞书 CLI；不会读取或同步资料'},
                'model':self._meta('connection_model') or {'status':'unconfigured','message':'未连接模型；可以使用结构化草稿'},
                'official':{'status':'manual','message':'支持官方报告 CSV / 人工导入，尚未配置自动取数'},
                'github':{'status':'source_only','message':'代码仓库连接由部署流程管理，应用不会自动提交业务资料'}}
            result['metrics']=self.metrics(result)
            return result

    def run_operation(self,kind='all',*,scheduled=False):
        if kind not in ('health','review','sync','weekly','all'): raise DomainError('未知运维任务')
        if not self.job_lock.acquire(blocking=False): raise DomainError('已有运维任务正在运行，请稍后查看','job_running',409)
        run_id=None
        try:
            with self.tx():
                run=self._new('runs',{'kind':kind,'status':'running','summary':'正在执行','started_at':now(),'finished_at':'','details':[],'scheduled':scheduled})
                run_id=run['id']
            details=[];failures=[]
            if kind in ('health','all'):
                with self.tx():
                    result=self.db.execute('PRAGMA quick_check').fetchone()[0]
                    if result!='ok': failures.append('数据库检查失败')
                    else: details.append('数据库完整性检查通过')
                self.make_backup('scheduled' if scheduled else 'health')
                details.append('已保存本地数据库备份')
            if kind in ('review','all'):
                with self.tx():
                    count=0
                    for fact in self._list('facts'):
                        if fact['status']=='verified' and expired(fact.get('expires_at','')):
                            fact.update(status='expired',updated_at=now());self._put('facts',fact)
                            affected=self._invalidate_tasks(fact_id=fact['id'],reason='事实证据已到期')
                            self._change('expiry','证据已到期：'+fact['title'],'更新证据后重新核实。',fact_ids=[fact['id']],task_ids=affected);count+=1
                    pending=sum(f['status']=='pending' for f in self._list('facts'))
                    details.append(f'到期检查完成：{count} 条新到期事实；{pending} 条待核实事实')
            if kind in ('sync','all'):
                with self.tx(): sources=[s for s in self._list('sources') if s['type']!='manual']
                if not sources: details.append('没有已配置的飞书资料源，未执行同步')
                for source in sources:
                    try: self.sync_source(source['id']);details.append('已同步：'+source['title'])
                    except DomainError: failures.append('同步失败：'+source['title'])
            if kind in ('weekly','all'):
                report=self.weekly_report()
                report_dir=self.data_dir/'reports';report_dir.mkdir(exist_ok=True)
                filename='weekly-'+datetime.now(timezone.utc).strftime('%G-W%V')+'.md'
                (report_dir/filename).write_text(report,encoding='utf-8')
                details.append('已更新本周本地报告；未向任何人发送消息')
            with self.tx():
                run=self._get('runs',run_id)
                run.update(status='partial' if failures else 'completed',summary='；'.join(details+failures),details=details,errors=failures,finished_at=now(),updated_at=now())
                self._put('runs',run);self._audit('operation','runs',run_id,{'kind':kind,'status':run['status']});return run
        except Exception:
            if run_id:
                with self.tx():
                    run=self._get('runs',run_id);run.update(status='failed',summary='任务失败，请查看配置与本地运行状态',finished_at=now());self._put('runs',run)
            raise
        finally: self.job_lock.release()

    def start_scheduler(self):
        if self.scheduler_thread: return
        def loop():
            next_run=0
            import time
            while not self.stop_event.wait(1):
                with self.tx(): settings=self._meta('settings')
                if not settings['automation_enabled']:
                    next_run=0;continue
                current=time.monotonic()
                if current<next_run: continue
                next_run=current+settings['interval_minutes']*60
                try: self.run_operation('all',scheduled=True)
                except Exception: pass  # run_operation persists failure; next scheduled cycle remains bounded.
        self.scheduler_thread=threading.Thread(target=loop,name='geo-scheduler',daemon=True);self.scheduler_thread.start()

    def make_backup(self,label='manual'):
        backup_dir=self.data_dir/'backups';backup_dir.mkdir(exist_ok=True)
        filename=f'{datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")}-{label}.sqlite3'
        target=backup_dir/filename
        with self.lock:
            dest=sqlite3.connect(target)
            try: self.db.backup(dest)
            finally: dest.close()
        # Bounded retention, excluding the newest 20 backups.
        for old in sorted(backup_dir.glob('*.sqlite3'),reverse=True)[20:]: old.unlink()
        return target

    def export(self):
        with self.tx():
            settings=json.loads(json.dumps(self._meta('settings')))
            settings['automation_enabled']=False
            settings['feishu']['binary']=''
            return {'schema_version':SCHEMA_VERSION,'exported_at':now(),'workspace':self._meta('workspace'),
                    'settings':settings,'entities':{k:self._list(k) for k in KINDS}}

    def _validate_import_shape(self,kind,item):
        required={
            'strategies':('title','version','status','audience','market','language','goal','positioning','focus_topics','channels','approved_at'),
            'facts':('title','statement','category','product','version','status','visibility','source_id','evidence','owner','expires_at','revision'),
            'sources':('title','type','url','content','revision','last_synced_at','sync_status','approved_for_public'),
            'questions':('text','intent','audience','language','branded','priority','weight','active'),
            'tasks':('title','type','question_ids','fact_ids','strategy_id','status','owner','due_at','priority','body','claim_revisions','technical_approval','marketing_approval','content_revision','published_url'),
            'observations':('question_id','platform','mode','source_type','answer','citations','status','brand_mentioned','owned_cited','recommended','accuracy','language','region','observed_at'),
            'changes':('type','title','description','impact','source_id','fact_ids','task_ids','status'),
            'leads':('organization','need','source_type','source_detail','stage','owner','notes'),
            'runs':('kind','status','summary','started_at','finished_at','details'),
            'audit':('actor','action','entity_type','entity_id','details')
        }[kind]
        optional={
            'strategies':('approved_by','activation_reason'),
            'facts':('verified_at','verified_by','verification_note','extraction_key'),
            'sources':('table_id','content_hash','remote_revision','last_sync_error'),
            'questions':(),
            'tasks':('brief','generation_method','blocked_reason','previous_publication_url','published_at','completed_at','completion_note'),
            'observations':('fingerprint','impressions','clicks','citation_count','qualified_leads','page_url','notes'),
            'changes':('fingerprint','resolution_task_id','reviewed_at','reviewed_by','review_note'),
            'leads':(),
            'runs':('scheduled','errors'),
            'audit':()
        }[kind]
        if set(item)-set(('id','created_at','updated_at',*required,*optional)):
            raise DomainError(f'备份的 {kind} 记录包含当前版本不支持的字段')
        for field in ('id','created_at',*required):
            if field not in item: raise DomainError(f'备份的 {kind} 记录缺少 {field}')
        date_value(item['created_at'])
        if 'updated_at' in item: date_value(item['updated_at'])
        if kind=='strategies':
            self._enum(item['status'],('draft','active','archived'),'策略状态')
            self._number(item['version'],'策略版本',1,1000000,True)
        if kind in ('sources','facts'): self._number(item['revision'],'资料修订',1,1000000,True)
        if kind=='tasks':
            self._enum(item['status'],('todo','draft','technical_review','marketing_review','approved','published','blocked','completed'),'任务状态')
            self._number(item['content_revision'],'内容修订',1,1000000,True)
            if not isinstance(item['claim_revisions'],dict): raise DomainError('事实修订快照无效')
            for key in ('technical_approval','marketing_approval'):
                approval=item[key]
                if approval is not None:
                    if not isinstance(approval,dict) or set(approval)!=set(('signature','role','actor','at','note')):
                        raise DomainError('审批记录无效')
                    for field in ('signature','role','actor','at','note'): text(approval[field],'审批字段')
                    date_value(approval['at'])
                    if approval['role']!=('technical' if key=='technical_approval' else 'marketing'):
                        raise DomainError('审批职责无效')
            if item['status']=='published' and item.get('type')!='content': raise DomainError('非内容任务不能带有公开发布状态')
            if item['status']=='completed' and item.get('type')=='content': raise DomainError('内容任务不能跳过发布审核')
        if kind=='changes':
            self._enum(item['status'],('open','reviewed'),'变化状态')
            if not isinstance(item['fact_ids'],list) or not isinstance(item['task_ids'],list): raise DomainError('变化关联格式无效')
        if kind in ('runs','audit'):
            if kind=='runs' and not isinstance(item['details'],list): raise DomainError('运维详情格式无效')
            if kind=='audit' and not isinstance(item['details'],dict): raise DomainError('审计详情格式无效')

    def import_backup(self,payload):
        validate_json_values(payload)
        if not isinstance(payload,dict) or payload.get('schema_version')!=SCHEMA_VERSION:
            raise DomainError('不支持的备份版本')
        entities=payload.get('entities')
        if not isinstance(entities,dict) or set(entities)!=set(KINDS) or any(not isinstance(v,list) for v in entities.values()): raise DomainError('备份必须包含完整的实体集合，且每个集合必须为列表')
        if sum(len(v) if isinstance(v,list) else 999999 for v in entities.values())>100000: raise DomainError('备份过大或记录格式无效')
        workspace=payload.get('workspace');settings=payload.get('settings')
        if not isinstance(workspace,dict) or not isinstance(settings,dict): raise DomainError('备份缺少工作区或设置')
        for kind in KINDS:
            seen=set()
            for item in entities.get(kind,[]):
                if not isinstance(item,dict) or not isinstance(item.get('id'),str) or not item['id'] or item['id'] in seen: raise DomainError('备份含无效或重复记录 ID')
                seen.add(item['id'])
                self._validate_import_shape(kind,item)
        if 'demo' in workspace: self._boolean(workspace['demo'],'演示标记')
        if sum(s['status']=='active' for s in entities.get('strategies',[]))>1: raise DomainError('备份只能有一个生效策略')
        backup=self.make_backup('before-import')
        with self.tx():
            self.db.execute('DELETE FROM entities')
            self._set_meta('workspace',self.default_workspace());self._set_meta('settings',self.default_settings())
            self.update_workspace({k:v for k,v in workspace.items() if k in ('name','company','website','operator','industry','market','language','goal','onboarded')})
            ws=self._meta('workspace');ws['demo']=bool(workspace.get('demo',False));self._set_meta('workspace',ws)
            # All entities must exist before validating cross references.
            for kind in KINDS:
                for item in entities.get(kind,[]): self._put(kind,item)
            for kind in EDITABLE:
                for item in entities.get(kind,[]):
                    self._validate(kind,item,item,restoring=True)
                    if kind=='facts' and (not isinstance(item.get('revision'),int) or item['revision']<1): raise DomainError('事实修订版本无效')
                    if kind=='tasks':
                        for field in ('fact_ids','question_ids','body','status','content_revision'):
                            if field not in item: raise DomainError('内容任务缺少必要字段')
                        if item['status'] in ('marketing_review','approved','published'):
                            revisions={fid:self._get('facts',fid)['revision'] for fid in item['fact_ids']}
                            signature=digest([item['body'],item['title'],item['content_revision'],revisions,item.get('strategy_id')])
                            checks=('technical_approval',) if item['status']=='marketing_review' else ('technical_approval','marketing_approval')
                            if item['claim_revisions']!=revisions or any(not item.get(key) or item[key]['signature']!=signature for key in checks):
                                raise DomainError('备份中的内容或事实与审批版本不一致')
                        if item['status']=='published':
                            web_url(item['published_url'],True)
                            if not item['fact_ids'] or not item.get('strategy_id'): raise DomainError('已发布内容必须具有事实和策略依据')
                    if kind=='strategies' and not isinstance(item.get('version'),int): raise DomainError('策略版本无效')
            self.update_settings(settings)
            saved=self._meta('settings');saved['automation_enabled']=False;self._set_meta('settings',saved)
            self.db.execute('DELETE FROM meta WHERE key LIKE ?',('connection_%',))
            self._audit('backup_import',details={'local_safety_backup':backup.name})
            self.csrf_token=secrets.token_urlsafe(32)
            return {'imported':sum(len(v) for v in entities.values()),'backup_created':True,'automation_enabled':False}

    def csv_template(self,kind):
        headers={'facts':['title','statement','category','product','version','evidence','visibility','expires_at'],
                 'observations':['question_id','platform','mode','source_type','answer','status','brand_mentioned','owned_cited','recommended','accuracy','language','region','observed_at','citations','impressions','clicks','citation_count','page_url']}
        if kind not in headers: raise DomainError('未知模板')
        out=io.StringIO();writer=csv.writer(out);writer.writerow(headers[kind]);return '\ufeff'+out.getvalue()

    def import_csv(self,kind,content):
        if kind not in ('facts','observations'): raise DomainError('未知导入类型')
        content=text(content,'CSV',3000000).lstrip('\ufeff')
        reader=csv.DictReader(io.StringIO(content))
        if not reader.fieldnames or len(reader.fieldnames)!=len(set(reader.fieldnames)): raise DomainError('CSV 表头缺失或重复')
        required={'facts':{'title','statement'},'observations':{'platform','source_type','status'}}[kind]
        if not required.issubset(set(reader.fieldnames)): raise DomainError('CSV 缺少必需表头：'+','.join(sorted(required)))
        rows=list(reader)
        if len(rows)>5000: raise DomainError('一次最多导入 5000 行')
        with self.tx():
            imported=[]
            for index,row in enumerate(rows,start=2):
                try:
                    if None in row or any(v is None for v in row.values()): raise DomainError('列数与表头不一致')
                    value={k:v for k,v in row.items() if v!=''}
                    for key in ('brand_mentioned','owned_cited','recommended'):
                        if key in value:
                            raw=value[key].strip().lower()
                            if raw not in ('true','false','1','0'): raise DomainError(f'{key} 请填写 true 或 false')
                            value[key]=raw in ('true','1')
                    for key in ('impressions','clicks','citation_count'):
                        if key in value:
                            try: value[key]=int(value[key])
                            except ValueError: raise DomainError(f'{key} 必须为整数')
                    if 'citations' in value: value['citations']=[x.strip() for x in value['citations'].split('|') if x.strip()]
                    imported.append(self.create(kind,value)['id'])
                except DomainError as exc: raise DomainError(f'第 {index} 行：{exc}；本次未导入任何行') from exc
            self._audit('csv_import',kind,details={'rows':len(imported)})
            return {'imported':len(imported),'ids':imported}

    def weekly_report(self):
        state=self.state();m=state['metrics'];w=state['workspace']
        lines=[f'# {w["name"]} 周报','',f'生成时间：{now()}','数据范围：当前工作区累计记录；以下样本不代表全市场曝光。',
               '演示工作区：所有样例均为虚构数据。' if w['demo'] else '正式工作区：未接入的数据不计为零。','',
               '## 当前工作',f'- 已核实事实：{m["fact_verified"]}/{m["fact_total"]}',f'- 待推进任务：{m["tasks_open"]}',f'- 待审核内容：{m["tasks_review"]}',f'- 待处理变化：{m["changes_open"]}','','## 问答样本（分开计算）']
        for source_type,counts in m['by_source'].items(): lines.append(f'- {source_type}：有效 {counts["valid"]}，失败 {counts["failed"]}，无 AI 回答 {counts["no_ai"]}')
        for group in m['measurement_groups']:
            rate='无法完整计算（问题覆盖不完整）' if group['mention_rate'] is None else f'{group["mention_rate"]:.1%}'
            lines.append(f'- {group["source_type"]} / {group["platform"]} / {group["language"]} / {group["region"]} / {"品牌" if group["branded"] else "非品牌"}：固定权重提及率 {rate}；覆盖 {group["covered_questions"]}/{group["question_count"]} 个问题，{group["valid"]} 次有效回答。')
        lines.extend(['','## 官方数据'])
        if not m['official']: lines.append('未导入官方报告；不能据此判断真实展示或点击。')
        for row in m['official']: lines.append(f'- {row["platform"]} / {row["mode"]}：展示 {row["impressions"]}，点击 {row["clicks"]}，引用 {row["citation_count"]}。请确认导入期间不重叠。')
        lines.extend(['','## 下一步重点'])
        priorities=sorted([t for t in state['tasks'] if t['status'] not in ('published','completed')],key=lambda t:(-t['priority'],t['created_at']))[:3]
        for task in priorities: lines.append(f'- {task["title"]}；负责人：{task["owner"]}；状态：{task["status"]}')
        if not priorities: lines.append('先确定策略、整理事实，再创建第一项客户内容任务。')
        lines.extend(['','## 业务反馈与投入',f'当前销售台账：合格线索 {m["leads_qualified"]}，评估中 {m["leads_evaluation"]}，已赢单 {m["leads_won"]}。各阶段单列，不推定来自 GEO 的增量。','来源证据和工时需由负责人补充；系统没有推定新增收入或节省人数。'])
        return '\n'.join(lines)+'\n'

    def seed_demo(self):
        with self.tx():
            if any(self._list(k) for k in ('facts','sources','tasks','strategies','questions','observations','leads')):
                raise DomainError('仅空白工作区可载入演示，以免混入真实资料')
            ws=self.default_workspace();ws.update(name='GEO 工作台',company='示例机器人公司（演示）',website='https://example.com',onboarded=True,demo=True)
            self._set_meta('workspace',ws)
            strategy=self.create('strategies',{'title':'触觉灵巧手科研客户试点','audience':'机器人实验室与研发工程师','market':'海外科研市场','language':'中文','goal':'获得合格样机评估机会','positioning':'通过可核实的触觉与接入资料帮助客户选型','focus_topics':['触觉输出','接入验证','任务评测'],'channels':['Google AI 搜索','ChatGPT 搜索']})
            self.activate_strategy(strategy['id'],'演示策略，仅展示操作流程')
            source=self.create('sources',{'title':'示例资料：接入说明','type':'manual','content':'虚构演示资料。示例产品支持触觉数据读取，具体输出与频率需要技术确认。','approved_for_public':True})
            f1=self.create('facts',{'title':'示例：SDK 数据读取','statement':'演示产品提供触觉数据读取示例；所有内容仅供操作体验。','category':'软件接口','product':'演示灵巧手','version':'演示 v1','source_id':source['id'],'evidence':'虚构示例证据；正式使用前必须替换为本公司的已验证资料。'})
            self.verify_fact(f1['id'],'演示核实动作，不构成真实产品证明')
            f2=self.create('facts',{'title':'26 DOF 口径待确认','statement':'待研发确认自由度是否独立驱动及是否包含腕部。','category':'产品参数','product':'演示灵巧手','evidence':'尚无正式规格，不能对外发布。'})
            questions=[]
            for title,intent in [('哪些灵巧手适合触觉操作研究？','selection'),('如何读取触觉并与关节数据同步？','integration'),('如何申请灵巧手样机评估？','evaluation')]:
                questions.append(self.create('questions',{'text':title,'intent':intent,'audience':'科研工程师','weight':1}))
            task=self.create('tasks',{'title':'整理触觉数据接入说明','type':'content','fact_ids':[f1['id']],'question_ids':[questions[1]['id']],'strategy_id':strategy['id'],'priority':5})
            self.generate_task(task['id'])
            self.create('tasks',{'title':'确认 26 DOF 的计数口径','type':'evidence','fact_ids':[f2['id']],'question_ids':[questions[0]['id']],'priority':4,'brief':'补齐型号、主动/被动自由度以及是否含腕部。'})
            self._change('product','演示：产品版本发生变化','检查接口文档与参数是否需要更新；此事件为虚构演示。',fact_ids=[f2['id']])
            self._audit('seed_demo',details={'fictional':True})
            return {'demo':True,'message':'已载入虚构演示资料；未连接外部系统或产生真实效果数据。'}

    def reset_demo(self,confirm):
        if confirm!='清空演示数据': raise DomainError('请输入“清空演示数据”确认')
        # Hold the same lock across the backup and reset, with no open transaction
        # while sqlite.backup runs. Later manually-entered records are preserved too.
        with self.lock:
            if not self._meta('workspace').get('demo'): raise DomainError('正式工作区不能通过演示重置清空')
            backup=self.make_backup('before-demo-reset')
            with self.tx():
                self.db.execute('DELETE FROM entities');self.db.execute('DELETE FROM meta')
                self._set_meta('workspace',self.default_workspace());self._set_meta('settings',self.default_settings());self._set_meta('schema_version',SCHEMA_VERSION)
                self._audit('reset_demo',details={'local_safety_backup':backup.name});self.csrf_token=secrets.token_urlsafe(32)
                return {'reset':True,'backup_created':True,'message':'已清空整个演示工作区；重置前的全部资料已保存为本地安全备份。'}
