import copy
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from geo_core import Core, DomainError

class CoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.core=Core(self.tmp.name)
    def tearDown(self):
        self.core.close();self.tmp.cleanup()
    def setup_work(self):
        c=self.core
        strategy=c.create('strategies',{'title':'试点','audience':'研发工程师','goal':'样机评估'})
        c.activate_strategy(strategy['id'])
        source=c.create('sources',{'title':'规格书','content':'已测试的数据接口。','approved_for_public':True})
        fact=c.create('facts',{'title':'数据接口','statement':'支持指定版本的数据输出','source_id':source['id'],'evidence':'规格 v1 第 3 页，实测记录 1'})
        c.verify_fact(fact['id'])
        question=c.create('questions',{'text':'如何选择？','intent':'selection'})
        task=c.create('tasks',{'title':'选型说明','fact_ids':[fact['id']],'question_ids':[question['id']],'strategy_id':strategy['id']})
        c.generate_task(task['id'])
        return strategy,source,fact,question,task
    def approved_task(self):
        rows=self.setup_work();task=rows[-1]
        for action in ('submit','technical_approve','marketing_approve'):
            self.core.transition_task(task['id'],{'action':action,'note':'已核对'})
        return rows
    def test_empty_workspace_no_fake_data_or_connection(self):
        state=self.core.state()
        self.assertFalse(state['workspace']['onboarded']);self.assertFalse(state['workspace']['demo'])
        self.assertEqual(state['facts'],[]);self.assertEqual(state['observations'],[])
        self.assertEqual(state['connections']['feishu']['status'],'unconfigured')
        self.assertFalse(state['settings']['automation_enabled'])
    def test_full_review_and_publish(self):
        *_,task=self.approved_task()
        result=self.core.transition_task(task['id'],{'action':'publish','published_url':'https://example.com/spec'})
        self.assertEqual(result['status'],'published')
        self.assertEqual(result['technical_approval']['actor'],result['marketing_approval']['actor'])
        self.assertNotEqual(result['technical_approval']['role'],result['marketing_approval']['role'])
        self.assertTrue(result['claim_revisions'])
    def test_cannot_skip_reviews(self):
        *_,task=self.setup_work()
        for action in ('technical_approve','marketing_approve','publish'):
            with self.assertRaises(DomainError): self.core.transition_task(task['id'],{'action':action,'published_url':'https://example.com'})
    def test_pending_fact_blocks_generation(self):
        strategy,source,fact,question,task=self.setup_work()
        self.core.update('facts',fact['id'],{'statement':'尚未确认的新说法'})
        with self.assertRaises(DomainError): self.core.generate_task(task['id'])
    def test_fact_change_invalidates_both_approvals(self):
        strategy,source,fact,question,task=self.approved_task()
        self.core.update('facts',fact['id'],{'version':'v2'})
        result=self.core.get('tasks',task['id'])
        self.assertEqual(result['status'],'blocked')
        self.assertIsNone(result['technical_approval']);self.assertIsNone(result['marketing_approval'])
        self.assertEqual(self.core.get('facts',fact['id'])['status'],'pending')
        with self.assertRaises(DomainError): self.core.transition_task(task['id'],{'action':'publish','published_url':'https://example.com'})
    def test_body_change_invalidates_review(self):
        *_,task=self.approved_task()
        result=self.core.update('tasks',task['id'],{'body':'不同版本的文字'})
        self.assertEqual(result['status'],'draft');self.assertIsNone(result['technical_approval'])
    def test_source_change_propagates(self):
        strategy,source,fact,question,task=self.approved_task()
        self.core.update('sources',source['id'],{'content':'接口已改变'})
        self.assertEqual(self.core.get('facts',fact['id'])['status'],'pending')
        self.assertEqual(self.core.get('tasks',task['id'])['status'],'blocked')
        change=next(x for x in self.core.state()['changes'] if x['type']=='source')
        self.assertIn(task['id'],change['task_ids'])
    def test_source_public_permission_revocation_invalidates(self):
        strategy,source,fact,question,task=self.approved_task()
        self.core.update('sources',source['id'],{'approved_for_public':False})
        with self.assertRaises(DomainError): self.core.verify_fact(fact['id'])
    def test_strategy_change_is_versioned(self):
        strategy,source,fact,question,task=self.approved_task()
        newer=self.core.create('strategies',{'title':'产品方向变化','audience':'集成商','goal':'联合评估'})
        self.core.activate_strategy(newer['id'],'产品方向变化')
        self.assertEqual(self.core.get('strategies',strategy['id'])['status'],'archived')
        self.assertEqual(self.core.get('tasks',task['id'])['status'],'blocked')
        self.assertEqual(newer['version'],2)
        with self.assertRaises(DomainError): self.core.update('strategies',newer['id'],{'goal':'悄悄覆盖'})
    def test_fact_cannot_be_verified_through_crud(self):
        with self.assertRaises(DomainError): self.core.create('facts',{'title':'x','statement':'x','status':'verified'})
        f=self.core.create('facts',{'title':'x','statement':'x'})
        with self.assertRaises(DomainError): self.core.verify_fact(f['id'])
    def test_internal_fact_not_used_in_public_draft(self):
        strategy,source,fact,question,task=self.setup_work()
        self.core.update('facts',fact['id'],{'visibility':'internal'})
        self.core.verify_fact(fact['id'])
        with self.assertRaises(DomainError): self.core.generate_task(task['id'])
    def test_source_extract_pending_internal_and_idempotent(self):
        source=self.core.create('sources',{'title':'素材','content':'第一段技术材料。\n\n第二段产品说明。'})
        first=self.core.extract_source(source['id']);second=self.core.extract_source(source['id'])
        self.assertEqual(first['created'],2);self.assertEqual(second['created'],0)
        self.assertEqual(second['skipped'],2)
        for fact in self.core.state()['facts']:
            self.assertEqual(fact['status'],'pending');self.assertEqual(fact['visibility'],'internal')
    def test_csv_all_or_nothing(self):
        csv='title,statement\n有效,有效的事实\n缺内容,\n'
        with self.assertRaises(DomainError): self.core.import_csv('facts',csv)
        self.assertEqual(self.core.state()['facts'],[])
        result=self.core.import_csv('facts','title,statement,evidence\n接口,支持接口,资料原文\n')
        self.assertEqual(result['imported'],1)
    def test_csv_boolean_validation(self):
        q=self.core.create('questions',{'text':'如何选？'})
        csv=f'question_id,platform,source_type,status,answer,brand_mentioned\n{q["id"]},ChatGPT,consumer,valid,回答,maybe\n'
        with self.assertRaises(DomainError): self.core.import_csv('observations',csv)
        self.assertEqual(self.core.state()['observations'],[])
    def test_backup_roundtrip_and_persistence(self):
        self.approved_task()
        self.core.create('leads',{'organization':'实验室','need':'验证接口','stage':'qualified','source_type':'self_reported'})
        exported=self.core.export();self.core.import_backup(exported)
        self.assertEqual(len(self.core.state()['facts']),1)
        self.assertEqual(self.core.state()['metrics']['leads_qualified'],1)
        self.assertTrue(list((Path(self.tmp.name)/'backups').glob('*.sqlite3')))
        self.core.close();self.core=Core(self.tmp.name)
        self.assertEqual(len(self.core.state()['tasks']),1)
    def test_invalid_import_preserves_existing_data(self):
        self.setup_work();before=self.core.export()
        bad=copy.deepcopy(before);bad['entities']['questions'][0].pop('active')
        with self.assertRaises(DomainError): self.core.import_backup(bad)
        self.assertEqual(len(self.core.state()['tasks']),1)
        self.assertTrue(self.core.state()['questions'][0]['active'])
    def test_invalid_reference_import_rolls_back(self):
        self.setup_work();bad=self.core.export();bad['entities']['tasks'][0]['fact_ids']=['missing']
        with self.assertRaises(DomainError): self.core.import_backup(bad)
        self.assertNotEqual(self.core.state()['tasks'][0]['fact_ids'],['missing'])
    def test_export_never_includes_env_secret(self):
        with patch.dict(os.environ,{'GEO_MODEL_API_KEY':'UNIQUE_PRIVATE_TEST_KEY'}):
            self.core.update_settings({'model':{'api_key':'SHOULD_NOT_STORE','enabled':False}})
            data=json.dumps(self.core.export())+json.dumps(self.core.state())
            self.assertNotIn('UNIQUE_PRIVATE_TEST_KEY',data);self.assertNotIn('SHOULD_NOT_STORE',data)
    def test_expiry_job_is_idempotent(self):
        strategy,source,fact,question,task=self.setup_work()
        with self.core.tx():
            f=self.core._get('facts',fact['id']);f['expires_at']='2000-01-01';self.core._put('facts',f)
        self.core.run_operation('review');count=len(self.core.state()['changes'])
        self.core.run_operation('review')
        self.assertEqual(len(self.core.state()['changes']),count)
        self.assertEqual(self.core.get('facts',fact['id'])['status'],'expired')
    def test_weekly_job_does_not_send_and_saves_file(self):
        run=self.core.run_operation('weekly')
        self.assertEqual(run['status'],'completed')
        self.assertEqual(len(list((Path(self.tmp.name)/'reports').glob('weekly-*.md'))),1)
        self.assertIn('未导入官方报告',self.core.weekly_report())
    def test_demo_is_explicit_and_cannot_overwrite_real(self):
        self.core.seed_demo()
        self.assertTrue(self.core.state()['workspace']['demo'])
        self.assertEqual(self.core.state()['observations'],[])
        self.core.reset_demo('清空演示数据')
        self.assertFalse(self.core.state()['workspace']['demo'])
        self.core.create('facts',{'title':'真实','statement':'真实数据'})
        with self.assertRaises(DomainError): self.core.seed_demo()
        with self.assertRaises(DomainError): self.core.reset_demo('清空演示数据')
    def test_leads_separate_stages(self):
        for stage in ('new','qualified','evaluation','won','lost'):
            self.core.create('leads',{'organization':stage,'stage':stage})
        metrics=self.core.state()['metrics']
        self.assertEqual(metrics['leads_total'],5)
        self.assertEqual(metrics['leads_qualified'],1);self.assertEqual(metrics['leads_evaluation'],1);self.assertEqual(metrics['leads_won'],1)
    def observe(self,q,source='consumer',mention=True,status='valid',**extra):
        return self.core.create('observations',{'question_id':q['id'],'platform':'Test Search','source_type':source,'answer':'原始回答' if status=='valid' else '', 'brand_mentioned':mention,'status':status,**extra})
    def test_weighted_metrics_not_pooled_counts(self):
        a=self.core.create('questions',{'text':'A','weight':1})
        b=self.core.create('questions',{'text':'B','weight':1})
        self.observe(a)
        for _ in range(9): self.observe(b,mention=False)
        group=self.core.state()['metrics']['measurement_groups'][0]
        self.assertEqual(group['mention_rate'],0.5)
        self.assertEqual(group['valid'],10)
    def test_incomplete_question_set_has_no_global_rate(self):
        a=self.core.create('questions',{'text':'A'});b=self.core.create('questions',{'text':'B'})
        self.observe(a);self.observe(b,status='failed')
        group=self.core.state()['metrics']['measurement_groups'][0]
        self.assertIsNone(group['mention_rate']);self.assertEqual(group['failed'],1)
        self.assertEqual(group['missing_question_ids'],[b['id']])
    def test_api_official_consumer_are_separated(self):
        q=self.core.create('questions',{'text':'问题'})
        self.observe(q,mention=False);self.observe(q,source='api',mention=True)
        self.core.create('observations',{'platform':'Google','source_type':'official','observed_at':'2026-12-12','impressions':100,'clicks':5})
        m=self.core.state()['metrics']
        self.assertEqual(len(m['measurement_groups']),2)
        self.assertEqual({g['source_type']:g['mention_rate'] for g in m['measurement_groups']},{'api':1.0,'consumer':0.0})
        self.assertEqual(m['official'][0]['clicks'],5)
        self.assertEqual(m['observations_valid'],2)
    def test_official_duplicate_is_not_counted_twice(self):
        payload={'platform':'Google','source_type':'official','observed_at':'2026-12-12','impressions':100,'clicks':5}
        a=self.core.create('observations',payload);b=self.core.create('observations',payload)
        self.assertEqual(a['id'],b['id']);self.assertEqual(self.core.state()['metrics']['official'][0]['impressions'],100)
    def test_market_change_creates_one_review_task(self):
        change=self.core.create('changes',{'title':'客户关注点变化','description':'更多客户询问部署条件'})
        self.core.review_change(change['id'],{'action':'create_task'})
        self.core.review_change(change['id'],{'action':'create_task'})
        self.assertEqual(len(self.core.state()['tasks']),1)
    def test_invalid_numeric_inputs(self):
        for bad in (float('nan'),float('inf'),-1,True):
            with self.assertRaises(DomainError): self.core.create('questions',{'text':'x','weight':bad})
    def test_model_failure_does_not_replace_draft(self):
        *_,task=self.setup_work();old=self.core.get('tasks',task['id'])['body']
        self.core.update_settings({'model':{'enabled':True,'model':'test'}})
        self.core.model_generator=lambda *args: (_ for _ in ()).throw(RuntimeError('SECRET'))
        with self.assertRaises(DomainError) as ctx: self.core.generate_task(task['id'])
        self.assertNotIn('SECRET',str(ctx.exception));self.assertEqual(self.core.get('tasks',task['id'])['body'],old)
    def test_source_identity_changes_invalidate_facts_and_approvals(self):
        for updates in ({'type':'feishu_doc'},{'table_id':'tblNewSource'}):
            with self.subTest(updates=updates):
                strategy,source,fact,question,task=self.approved_task()
                self.core.update('sources',source['id'],updates)
                self.assertEqual(self.core.get('facts',fact['id'])['status'],'pending')
                result=self.core.get('tasks',task['id'])
                self.assertEqual(result['status'],'blocked');self.assertIsNone(result['technical_approval'])
    def test_demo_reset_backs_up_later_user_data(self):
        self.core.seed_demo()
        real=self.core.create('facts',{'title':'后来加入的真实资料','statement':'真实事实'})
        result=self.core.reset_demo('清空演示数据')
        self.assertTrue(result['backup_created'])
        paths=list((Path(self.tmp.name)/'backups').glob('*before-demo-reset.sqlite3'))
        self.assertEqual(len(paths),1)
        with sqlite3.connect(paths[0]) as saved:
            row=saved.execute('SELECT data FROM entities WHERE kind=? AND id=?',('facts',real['id'])).fetchone()
        self.assertEqual(json.loads(row[0])['statement'],'真实事实')
    def test_non_content_task_can_complete_but_not_publish(self):
        task=self.core.create('tasks',{'title':'研究方向','type':'review','body':'研究结果'})
        for action in ('submit','technical_approve','marketing_approve'):
            self.core.transition_task(task['id'],{'action':action})
        with self.assertRaises(DomainError): self.core.transition_task(task['id'],{'action':'publish','published_url':'https://example.com'})
        completed=self.core.transition_task(task['id'],{'action':'complete','note':'已完成评估'})
        self.assertEqual(completed['status'],'completed');self.assertEqual(self.core.state()['metrics']['tasks_open'],0)
        changed=self.core.update('tasks',task['id'],{'type':'content'})
        self.assertEqual(changed['status'],'draft');self.assertIsNone(changed['technical_approval'])
        with self.assertRaises(DomainError): self.core.transition_task(task['id'],{'action':'submit'})
    def test_connection_configuration_changes_clear_readiness(self):
        with patch('adapters.feishu.FeishuAdapter.status',return_value={'status':'ready','authenticated':True,'network_verified':False}):
            result=self.core.test_connection('feishu')
        self.assertFalse(result['network_verified']);self.assertTrue(self.core.state()['settings']['feishu']['configured'])
        self.core.update_settings({'feishu':{'binary':'/definitely/missing/lark-cli'}})
        state=self.core.state()
        self.assertEqual(state['connections']['feishu']['status'],'unconfigured');self.assertFalse(state['settings']['feishu']['configured'])
        with self.core.tx(): self.core._set_meta('connection_model',{'status':'ready'})
        self.core.update_settings({'model':{'model':'new-model'}})
        self.assertEqual(self.core.state()['connections']['model']['status'],'unconfigured')
    def test_sanitized_adapter_error_survives_without_replacing_content(self):
        from adapters.feishu import AdapterError
        source=self.core.create('sources',{'title':'飞书材料','type':'feishu_doc','url':'https://example.feishu.cn/docx/Token','content':'旧快照'})
        with patch('adapters.feishu.FeishuAdapter.read_document',side_effect=AdapterError('读取期间资料发生变化，请重试','snapshot_changed')):
            with self.assertRaises(DomainError) as failure: self.core.sync_source(source['id'])
        self.assertEqual(failure.exception.code,'snapshot_changed');self.assertEqual(failure.exception.status,409)
        saved=self.core.get('sources',source['id'])
        self.assertEqual(saved['content'],'旧快照');self.assertIn('资料发生变化',saved['last_sync_error'])
    def test_missing_or_nonfinite_import_does_not_replace_workspace(self):
        self.setup_work()
        for mutation in ('missing_kinds','infinite'):
            payload=self.core.export()
            if mutation=='missing_kinds': payload['entities']={}
            else: payload['entities']['audit'][0]['details']['huge']=float('inf')
            with self.subTest(mutation=mutation),self.assertRaises(DomainError): self.core.import_backup(payload)
            self.assertEqual(len(self.core.state()['facts']),1)
            json.dumps(self.core.state(),allow_nan=False)
    def test_oversized_sync_preserves_old_material_and_reports_limit(self):
        source=self.core.create('sources',{'title':'飞书材料','type':'feishu_doc','url':'https://example.feishu.cn/docx/Token','content':'旧快照'})
        with patch('adapters.feishu.FeishuAdapter.read_document',return_value={'content':'x'*500001,'revision':'2'}):
            with self.assertRaises(DomainError) as failure: self.core.sync_source(source['id'])
        self.assertEqual(failure.exception.status,400)
        self.assertIn('长度限制',str(failure.exception))
        self.assertEqual(self.core.get('sources',source['id'])['content'],'旧快照')
    def test_import_unknown_fields_and_changed_review_versions_rejected(self):
        *_,task=self.approved_task()
        unknown=self.core.export();unknown['entities']['tasks'][0]['bypass_approval']=True
        with self.assertRaises(DomainError): self.core.import_backup(unknown)
        changed=self.core.export();changed['entities']['tasks'][0]['body']='未经审批的变更'
        with self.assertRaises(DomainError): self.core.import_backup(changed)
        self.assertEqual(self.core.get('tasks',task['id'])['status'],'approved')

if __name__=='__main__': unittest.main()
