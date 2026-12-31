import ipaddress
import contextlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

from core import backup,chat,contracts,notify,probes,state,stage1
from test_contracts import SITE,RES,MON


class Cases(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)


class Plan(Cases):
    def setUp(self):
        super().setUp()
        self.settings=stage1.blank('demo','UTC')
        self.facts=dict(architecture='test',interfaces={},mounts={},ports=['tcp4/80'],tools={},
                        systemd=False,docker=None,compose=None)

    def test_blank(self):
        site=self.root/'target'
        stage1.write_blank(site,'demo','UTC')
        self.assertEqual(stage1.inputs(site),self.settings)
        plan=stage1.preview('new',self.settings,self.facts)
        self.assertEqual((plan['resources'],plan['probes']),(0,0))
        self.assertFalse(plan['apply'])
        self.assertNotIn('review-container-runtime',plan['steps'])
        with self.assertRaises(ValueError):
            stage1.write_blank(site,'demo','UTC')

    def test_diff(self):
        self.settings['site.toml']+=b'\n[host]\narchitecture="other"\ninterface="adapter"\nports=["tcp4/80"]\nmounts=["/"]\n'
        doc=stage1.preview('expand',self.settings,self.facts)
        keys={x['field'] for x in doc['differences']}
        self.assertTrue({'interface','architecture','mount /','available tcp4/80'}<=keys)

    def test_canonical_addresses_and_ports(self):
        self.facts['interfaces']={'adapter':dict(ipv6=['2001:db8::1'])}
        self.settings['site.toml']+=b'\n[host]\nipv6=["2001:0db8:0:0:0:0:0:1"]\nports=["tcp4/00080"]\n'
        doc=stage1.preview('expand',self.settings,self.facts)
        fields={row['field'] for row in doc['differences']}
        self.assertIn('available tcp4/80',fields)
        self.assertNotIn('ipv6',fields)

    def test_resume(self):
        plan=stage1.preview('restore',self.settings,self.facts)
        self.assertIn('confirm-single-writer',plan['steps'])
        self.assertEqual(stage1.preview('resume',self.settings,self.facts,prior=plan),plan)
        for obj in [dict(self.facts,ports=[]),dict(self.facts,architecture='new')]:
            with self.assertRaises(ValueError):
                stage1.preview('resume',self.settings,obj,prior=plan)
        with self.assertRaises(ValueError):
            stage1.preview('resume',self.settings,self.facts,prior=dict(plan,apply=True))

    def test_inspect(self):
        self.assertFalse(stage1.preview('inspect',self.settings,self.facts)['steps'])
        self.assertFalse(list(self.root.iterdir()))

    def test_no_secret(self):
        with self.assertRaises(ValueError):
            stage1.blank('bad/path','UTC')
        for field in (b'key',b'password',b'token'):
            with self.assertRaises(ValueError):
                contracts.config(SITE+field+b'="x"',RES,MON)

    def test_unavailable(self):
        result=stage1.detect(run=lambda *args:None)
        for field in ('interfaces','ports','docker','compose'):
            self.assertIsNone(result[field])
        self.assertGreater(result['memory_mib'],0)

    def test_inventory(self):
        def run(*cmd):
            if cmd[0]=='ip':
                return json.dumps([dict(ifname='demo',addr_info=[
                    dict(scope='global',local='2001:db8::1'),dict(scope='global',local=str(ipaddress.IPv4Address(0)))])])
            if cmd[0]=='ss':
                return 'tcp LISTEN 0 128 *:80 *:*'
            return 'test'
        result=stage1.detect(run=run)
        self.assertEqual(result['ports'],['tcp4/80','tcp6/80'])
        self.assertEqual(result['interfaces']['demo']['ipv6'],['2001:db8::1'])
        self.assertTrue(result['interfaces']['demo']['ipv4'])


class Alerts(Cases):
    def test_original_keys_are_explicit_and_filtered(self):
        rows={'a.b':dict(status='warning',n=3,x=float('nan'),y=float('inf'),z='private',extra=4),
              'hidden':dict(status='ok')}
        args=(rows,1,30,['n','x','y','z'])
        self.assertEqual(notify.public(*args)['checks'],{})
        selected=notify.public(*args,original_keys=['a.b'])
        self.assertEqual(selected['checks'],{'a.b':dict(status='warning',n=3)})
        for bad in (dict(original_keys='a.b'),dict(original_keys=['.bad']),
                    dict(original_keys=['a.b'],aliases={'a.b':'name'})):
            with self.assertRaises(ValueError):
                notify.public(*args,**bad)

    def test_suppression(self):
        dep=[dict(parent='root',children=['child*'],states=['critical'])]
        result=notify.incidents(dict(root=dict(status='critical'),child=dict(status='warning')),dep)
        self.assertEqual(list(result),['root'])

    def test_wildcard_keeps_parent(self):
        rows=dict(web=dict(status='critical'),web_child=dict(status='critical'))
        for pattern in ('web*','*'):
            rules=[dict(parent='web',children=[pattern],states=['critical'])]
            incidents=notify.incidents(rows,rules)
            self.assertEqual(list(incidents),['web'])
            self.assertEqual(incidents['web']['level'],3)

    def test_ledger(self):
        ledger={}
        sent=[]
        def tick(**values):
            rows={k:dict(status=v) for k,v in values.items()}
            obs=notify.incidents(rows,[],lambda k:'group')
            notify.dispatch(ledger,obs,10,sent.append,lambda changes,*_:changes,rows)
        tick(a='warning',b='warning')
        tick(a='warning',b='warning')
        tick(a='critical',b='warning')
        tick(a='ok')
        tick(a='ok',b='unknown')
        tick(a='ok',b='ok')
        tick(a='ok',b='ok')
        self.assertEqual(sent,[{'group':2},{'group':3},{'group':0}])

    def test_retry(self):
        send=Mock(side_effect=[OSError,None])
        def run(now):
            notify.cycle(self.root,{'item':dict(status='warning')},now,ttl=30,zone='UTC',
              clock=lambda:now,routes={},eligible={},beat=None,write=lambda doc:None,allowed=[],
              send=send,render=lambda *_:'alert')
        for now in [1,2,601,602]:
            run(now)
        self.assertEqual(send.call_count,2)

    def test_heartbeat(self):
        sent=[]
        def beat(key):
            sent.append(key)
            if len(sent)==1:
                raise TimeoutError
        def cycle(ts,eligible=True):
            return notify.cycle(self.root,{},ts,ttl=30,zone='UTC',routes=dict(a=dict(period=300)),aliases={'heartbeat.a':'pulse'},
                eligible={'a':eligible},clock=lambda:ts,beat=beat,write=lambda doc:None,allowed=[])
        self.assertEqual(cycle(1)['checks']['pulse']['status'],'warning')
        for ts in (5,8,303):
            cycle(ts)
        cycle(605,False)
        self.assertEqual(sent,['a','a','a'])
        with self.assertRaises(ValueError):
            notify.cycle(self.root,{},1,ttl=20,zone='UTC',routes={},eligible={},clock=lambda:99,
                        beat=beat,write=None,allowed=[])

    def test_changed_heartbeat_period(self):
        sent=[]
        def cycle(period,eligible=True):
            notify.cycle(self.root,{},1800000000,ttl=30,zone='UTC',
                         routes=dict(a=dict(period=period)),eligible={'a':eligible},
                         clock=lambda:1800000001,beat=sent.append,write=lambda _:None,allowed=[])
        cycle(300)
        cycle(600,False)
        self.assertEqual(sent,['a'])
        for period in (600,'day',300):
            cycle(period)
            cycle(period)
        self.assertEqual(sent,['a']*4)

    def test_reserved_names(self):
        spec=MON+b'[probes.publication]\nkind="unit"\ntarget="demo.service"\n'
        with self.assertRaisesRegex(ValueError,'reserved'):
            contracts.config(SITE.replace(b'monitor=false',b'monitor=true'),RES,spec)
        effect=Mock()
        for key in ('publication','heartbeat.a'):
            with self.assertRaisesRegex(ValueError,'reserved'):
                notify.cycle(self.root,{key:dict(status='critical')},1,ttl=30,zone='UTC',
                             routes=dict(a=dict(period=30)),eligible={'a':True},
                             clock=lambda:1,beat=effect,write=effect,send=effect,allowed=[])
        effect.assert_not_called()
        self.assertFalse((self.root/'delivery.json').exists())

    def test_heartbeat_transport(self):
        with patch.object(notify.http.client,'HTTPSConnection') as conn:
            reply=conn.return_value.getresponse.return_value
            reply.status=200
            reply.read.return_value=b'OK'
            notify.heartbeat('example.org','a'*24)
            reply.status=302
            with self.assertRaises(ValueError):
                notify.heartbeat('example.org','a'*24)

    def test_aliases_are_opt_in(self):
        rows={'example.org':dict(status='warning',raw='hidden'), 'other':dict(status='ok')}
        self.assertFalse(notify.public(rows,1,30,[])['checks'])
        with self.assertRaises(ValueError):
            notify.public(rows,1,30,[],aliases={k:'same' for k in rows})
        views=[]
        notify.cycle(self.root,rows,1,ttl=30,zone='UTC',routes={},eligible={},clock=lambda:1,
                     beat=None,write=views.append,allowed=['raw'],aliases={'example.org':'first'})
        self.assertEqual(views[0]['checks'],{'first':{'status':'warning'}})
        self.assertNotIn('example',json.dumps(views[0]))

    def test_projection(self):
        result=notify.public(dict(item=dict(status='ok',info='hidden',score=12,raw=22)),1,30,['score','info'],aliases={'item':'item'})
        self.assertEqual(result['checks'],dict(item=dict(status='ok',score=12)))

    def test_probes(self):
        spec=dict(kind='https',url='https://example.org/',expected_status=302,location='https://example.org/a')
        def check(location,days):
            return probes.endpoint(spec,10,lambda *_:(302,location,10+days*86400))['status']
        self.assertEqual(check('/a',70),'ok')
        self.assertEqual(check('/a',10),'warning')
        self.assertEqual(check('/b',70),'critical')
        self.assertEqual(check('/a',2),'critical')
        result=probes.sample({'x':spec},1,None,get=Mock(side_effect=OSError))
        self.assertEqual(result['x']['status'],'critical')

    def test_missing_mount(self):
        spec=dict(kind='host',mount=str(self.root),thresholds=[80,90])
        with patch.object(probes.os,'statvfs') as stat:
            row=probes.sample({'disk':spec},1,None)['disk']
        self.assertEqual(row,dict(status='critical',reason='mount',at=1))
        stat.assert_not_called()

    def test_docker(self):
        for value,level in [('healthy','ok'),('starting','warning'),('unhealthy','critical')]:
            obj=probes.docker('fixture',lambda *_:json.dumps(dict(Running=True,Health=dict(Status=value))))
            self.assertEqual(obj['status'],level)


class Reader(Cases):
    def setUp(self):
        super().setUp()
        self.view=SimpleNamespace(COMMANDS=['/show'],render=lambda *_:'reply',UNAVAILABLE='unavailable')
        self.api=SimpleNamespace(view=self.view,user=12,chat=12,send=Mock())
        self.msg={'from':dict(id=12,is_bot=False),'chat':dict(id=12,type='private'),'date':10,'text':'/show'}

    def test_filter(self):
        def cmd(msg):
            return chat.command(dict(message=msg,update_id=1),self.api,10)
        self.assertEqual(cmd(self.msg),'/show')
        cases=[dict(text='/other'),dict(date=-200),dict(forward_origin={}),dict(edit_date=10),
               dict(via_bot={}),dict(chat=dict(type='group',id=12)),dict(chat=dict(type='private',id=13)),
               {'from':dict(id=13,is_bot=False)},{'from':dict(id=12,is_bot=True)},dict(reply_to_message={})]
        for extra in cases:
            self.assertIsNone(cmd(self.msg|extra))
        self.assertIsNone(chat.command(dict(edited_message=self.msg,update_id=1),self.api,10))

    def test_stale(self):
        self.api.updates=lambda _:[dict(message=self.msg,update_id=4)]
        self.assertEqual(chat.poll(self.api,0,lambda:dict(generated=1,expires=3),lambda:10),5)
        self.api.send.assert_called_once_with('unavailable')

    def test_unauthorized_no_read(self):
        self.api.updates=lambda _:[dict(message=dict(self.msg,text='/other'),update_id=4)]
        load=Mock()
        chat.poll(self.api,0,load,lambda:10)
        self.api.send.assert_not_called()
        load.assert_not_called()

    def test_utf16(self):
        text='\U0001f7e2\nabc'
        self.assertEqual(chat.entities(text,lambda *_:'bold')[1]['offset'],3)
        self.assertEqual(chat.clip(text,1),'')
        self.assertEqual(chat.clip(text,2),text[0])


class Schedule(Cases):
    def setUp(self):
        super().setUp()
        self.cfg=dict(tasks={'a':dict(at=0,hook='collect',destinations=['origin','other'])},
                      stores=dict(origin={'last':1},other={'last':1}),cleanup=False,
                      retry_seconds=[10,20],weekday=6,minute=1439)
        self.stores={k:Mock(expected=k) for k in ('origin','other')}
        self.stores['origin'].backup.return_value='a'*64
        self.stores['other'].copy.return_value='b'*64
        self.engine=backup.Engine(self.root,'fixture','UTC',self.cfg,self.stores,self.collect)

    @contextlib.contextmanager
    def collect(self,key,spec):
        with tempfile.TemporaryDirectory(dir=self.root) as d:
            folder=Path(d)
            (folder/'manifest').write_bytes(b'data')
            (folder/'manifest').chmod(0o600)
            yield folder,'manifest'

    def test_persistent_retry(self):
        self.stores['other'].copy.side_effect=[TimeoutError,TimeoutError,'b'*64]
        for n in (1,5,11,30):
            self.assertTrue(self.engine.tick(n)['faults'])
        self.assertFalse(self.engine.tick(31)['faults'])
        self.assertEqual(self.stores['origin'].backup.call_count,1)
        self.assertEqual(self.stores['other'].copy.call_count,3)

    def test_fallback(self):
        self.stores['origin'].backup.side_effect=OSError
        self.stores['other'].backup.return_value='d'*64
        result=self.engine.tick(1)
        self.assertEqual(result['fallback'][0]['verified']['other'],'d'*64)
        with self.assertRaises(ValueError):
            self.engine.cleanup()

    def test_mutex(self):
        with state.exclusive(self.root),self.assertRaises(BlockingIOError):
            self.engine.tick(1)

    def test_cleanup_protected(self):
        self.engine.tick(1)
        with self.assertRaises(ValueError):
            self.engine.cleanup(apply=True)
        self.stores['origin'].snapshots.return_value=[dict(id='f'*64,tags=['a'],hostname='fixture')]
        with self.assertRaises(ValueError):
            self.engine.cleanup()
        self.stores['origin'].raw.assert_not_called()

    def test_interrupted(self):
        self.stores['other'].copy.side_effect=SystemExit
        with self.assertRaises(SystemExit):
            self.engine.tick(1)
        self.stores['other'].copy.side_effect=None
        self.assertFalse(self.engine.tick(2,deliver_only=True)['faults'])
        self.assertEqual(self.stores['origin'].backup.call_count,1)

    def test_durable_success(self):
        for phase in ('collect','copy'):
            with self.subTest(phase=phase):
                engine=self.engine
                save=engine._save
                def cut():
                    save()
                    s=engine.s
                    if s['slots'] and (phase=='collect' or s['points'][0]['sent']):
                        raise SystemExit
                with patch.object(engine,'_save',cut),self.assertRaises(SystemExit):
                    engine.tick(1)
                self.assertIsNone(engine.status()['running'])
                self.assertFalse(engine.tick(2)['faults'])
                self.inventory(['a'],['b'])
                self.assertEqual(engine.cleanup(),dict(origin=[],other=[]))
                engine.file.unlink()

    def test_unknown_schedule(self):
        row=dict(self.engine.status(),schema=2)
        state.save(self.engine.file,row)
        with self.assertRaisesRegex(ValueError,'review'):
            self.engine.tick(1)
        self.assertEqual(state.read(self.engine.file),row)
        self.stores['origin'].backup.assert_not_called()

    def test_large_receipt_index(self):
        ledger=backup.ledger
        s=self.engine.tick(1)
        point=s['points'][0]
        s['points']=[dict(point,id=f'{i:064x}',proof=dict(path='p',samples=['a'*4096]),
                          sent={'other':f'{i+2000:064x}'}) for i in range(1024)]
        self.assertGreater(len(state.encode(s)),state.LIMIT)
        path=self.engine.file
        ledger.commit(path,s)
        self.assertEqual(self.engine.status(),s)
        self.assertLess(path.stat().st_size,state.LIMIT)
        self.assertFalse(self.stores['origin'].raw.called)
        pages=list(self.root.glob('receipts-*.json'))
        self.assertTrue(pages)
        with patch.object(ledger,'save',side_effect=OSError),self.assertRaises(OSError):
            ledger.commit(path,dict(s,points=[]))
        self.assertEqual(self.engine.status(),s)
        saved=state.read(pages[0])
        state.save(pages[0],dict(points=[]))
        with self.assertRaisesRegex(ValueError,'page mismatch'):
            self.engine.tick(2)
        state.save(pages[0],saved)
        ledger.commit(path,dict(s,points=[point]))
        self.assertEqual(self.engine.status()['points'],[point])
        self.assertFalse(any(page.exists() for page in pages))

    def test_repository_process(self):
        password=self.root/'key'
        password.write_bytes(b'fixture')
        password.chmod(0o600)
        binary=self.root/'test'
        binary.write_text('#!/bin/sh\nhead -c 2097152 /dev/zero\n')
        binary.chmod(0o700)
        repo=backup.Restic(str(binary),str(self.root),'a'*64,password,zone='UTC',timeout_seconds=1)
        sizes=[]
        self.assertEqual(repo.raw('dump',consume=lambda b:sizes.append(len(b))),b'')
        self.assertEqual(sum(sizes),2097152)
        self.assertLessEqual(max(sizes),65536)
        binary.write_text('#!/bin/sh\nsleep 30 & wait\n')
        with self.assertRaises(TimeoutError):
            repo.raw('snapshots')

    def test_evidence_readback(self):
        repo=object.__new__(backup.Restic)
        blocks=iter([b'data',b'wrong'])
        repo.raw=Mock(side_effect=lambda *args,consume:consume(next(blocks)))
        import hashlib
        sample=dict(path='sample',digest=hashlib.sha256(b'data').hexdigest())
        with self.assertRaises(ValueError):
            repo.verify('a'*64,dict(sample,samples=[sample]))
        self.assertEqual(repo.raw.call_count,2)

    def test_retry_checks_only_unfinished_stores(self):
        self.cfg.update(weekday=3,minute=0,cleanup=True)
        self.inventory(['a'],['b'])
        first,last=self.stores['origin'],self.stores['other']
        last.raw.side_effect=[TimeoutError,TimeoutError,b'',b'']
        for now in (1,11,31):
            engine=backup.Engine(self.root,'fixture','UTC',self.cfg,self.stores,self.collect)
            result=engine.tick(now)
            if now<31:
                self.assertIn('maintenance',result['faults'])
                first.preview.assert_not_called()
        self.assertFalse(result['faults'])
        for repo,attempts in ((first,1),(last,3)):
            self.assertEqual([c.args for c in repo.raw.call_args_list],
                             [('check','--read-data')]*attempts+[('prune',)])

    def test_interrupted_store_check(self):
        self.cfg.update(weekday=3,minute=0)
        self.stores['other'].raw.side_effect=SystemExit
        with self.assertRaises(SystemExit):
            self.engine.tick(1)
        self.stores['other'].raw.side_effect=None
        engine=backup.Engine(self.root,'fixture','UTC',self.cfg,self.stores,self.collect)
        self.assertFalse(engine.tick(2)['faults'])
        self.assertEqual(self.stores['origin'].raw.call_count,1)
        self.assertEqual(self.stores['other'].raw.call_count,2)

    def test_cleanup_retry_reuses_completed_check(self):
        self.cfg.update(weekday=3,minute=0,cleanup=True)
        self.inventory(['f','a'],['b'])
        for now in (1,11,31):
            self.assertIn('maintenance',self.engine.tick(now)['faults'])
        self.stores['origin'].backup.return_value='c'*64
        self.stores['other'].copy.return_value='e'*64
        self.inventory(['c'],['e'])
        self.assertFalse(self.engine.tick(86431)['faults'])
        for repo in self.stores.values():
            self.assertEqual([c.args for c in repo.raw.call_args_list],
                             [('check','--read-data'),('prune',)])
        self.stores['origin'].backup.return_value='d'*64
        self.stores['other'].copy.return_value='f'*64
        self.inventory(['d'],['f'])
        self.assertFalse(self.engine.tick(7*86400+1)['faults'])
        for repo in self.stores.values():
            checks=[c.args for c in repo.raw.call_args_list if c.args[0]=='check']
            self.assertEqual(checks,[('check','--read-data'),('check',)])

    def test_new_week_during_cleanup_failure(self):
        self.cfg.update(weekday=3,minute=0,cleanup=True)
        self.inventory(['f','a'],['b'])
        self.assertIn('maintenance',self.engine.tick(1)['faults'])
        self.stores['origin'].backup.return_value='c'*64
        self.stores['other'].copy.return_value='d'*64
        self.inventory(['f','c'],['d'])
        self.assertIn('maintenance',self.engine.tick(7*86400+1)['faults'])
        for repo in self.stores.values():
            self.assertEqual([c.args for c in repo.raw.call_args_list],
                             [('check','--read-data'),('check',)])

    def maintenance_at(self,day,time='04:30',deliver=False):
        from datetime import datetime
        self.cfg.update(tasks={},weekday=6,minute=270)
        engine=backup.Engine(self.root,'fixture','Asia/Shanghai',self.cfg,self.stores,None)
        return engine.tick(datetime.fromisoformat(day+'T'+time+':00+08:00').timestamp(),
                           deliver_only=deliver)

    def test_missed_monthly_read(self):
        for day in ('2027-01-02','2027-01-04','2027-01-05','2027-01-10',
                    '2027-02-01','2027-02-08','2027-02-08'):
            self.maintenance_at(day,'04:29')
            self.maintenance_at(day,deliver=True)
            self.maintenance_at(day)
        for repo in self.stores.values():
            self.assertEqual([c.args for c in repo.raw.call_args_list],
                             [('check','--read-data'),('check',),('check','--read-data')])

    def test_late_monthly_retry(self):
        first,last=self.stores.values()
        last.raw.side_effect=[TimeoutError,b'',b'']
        self.assertIn('maintenance',self.maintenance_at('2027-01-12')['faults'])
        self.assertFalse(self.maintenance_at('2027-01-13')['faults'])
        self.maintenance_at('2027-01-17')
        self.assertEqual([c.args for c in first.raw.call_args_list],[('check','--read-data'),('check',)])
        self.assertEqual([c.args for c in last.raw.call_args_list],[('check','--read-data')]*2+[('check',)])

    def test_interrupted_catch_up_across_months(self):
        first,last=self.stores.values()
        last.raw.side_effect=[SystemExit,b'']
        with self.assertRaises(SystemExit):
            self.maintenance_at('2027-01-31')
        state=self.maintenance_at('2027-02-08')
        self.assertEqual(state['slots']['.full'],'2027-02-07')
        self.assertFalse(state['faults'])
        self.maintenance_at('2027-02-09')
        for repo in first,last:
            self.assertEqual([c.args for c in repo.raw.call_args_list],[('check','--read-data')]*2)

    def test_no_repetition_after_legacy_first_slot(self):
        self.maintenance_at('2027-01-03')
        doc=self.engine.status()
        doc['slots'].pop('.full',None)
        state.save(self.engine.file,doc)
        self.maintenance_at('2027-01-04')
        self.maintenance_at('2027-01-10')
        self.maintenance_at('2027-01-11')
        for repo in self.stores.values():
            self.assertEqual([c.args for c in repo.raw.call_args_list],[('check','--read-data'),('check',)])

    def test_delayed_check(self):
        self.cfg.update(weekday=3,minute=0)
        self.stores['origin'].raw.side_effect=[TimeoutError,b'']
        self.assertIn('maintenance',self.engine.tick(1)['faults'])
        self.assertNotIn('maintenance',self.engine.tick(86401)['faults'])
        self.stores['other'].raw.assert_called_once_with('check','--read-data',consume=backup.discard)

    def test_inactive_daemon_not_contacted(self):
        def query(*args):
            if args[0]=='systemctl':
                return 'inactive'
            if args[:2]==('docker','version'):
                self.fail('unexpected socket activation')
        result=stage1.detect(run=query)
        self.assertEqual(result['docker_state'],'inactive')
        self.assertIsNone(result['docker'])

    def test_single_store_recovery(self):
        self.cfg['tasks']['a']['destinations']=['origin']
        self.cfg['stores'].pop('other')
        self.stores.pop('other')
        self.stores['origin'].backup.side_effect=[OSError,'a'*64]
        self.assertFalse(self.engine.tick(1).get('fallback'))
        self.assertFalse(self.engine.tick(11)['faults'])
        self.inventory(['a'],[])
        self.assertEqual(self.engine.cleanup(),{'origin':[]})

    def inventory(self,primary,replicas):
        for key,ids in [('origin',primary),('other',replicas)]:
            if key not in self.stores:
                continue
            rows=[dict(id=k*64,hostname='fixture',tags=['a']) for k in ids]
            for row in rows:
                if row['id']=='b'*64:
                    row['original']='a'*64
            self.stores[key].snapshots.return_value=rows
            self.stores[key].preview.return_value={'keep':rows[-1:],'remove':rows[:-1]}

    def fallback(self):
        self.stores['origin'].backup.side_effect=[TimeoutError,'a'*64]
        self.stores['other'].backup.return_value='d'*64
        self.assertTrue(self.engine.tick(1)['fallback'])
        self.inventory(['a'],['d','b'])

    def test_external_retention(self):
        self.fallback()
        pending=self.engine.status()['fallback']
        points=self.engine.tick(11)['points']
        original=state.encode([points,pending])
        before={p.name:p.read_bytes() for p in self.root.iterdir()}
        self.cfg['cleanup']=True
        def retain(**kw):
            return backup.retain(self.root,'fixture','UTC',self.cfg,self.stores,points,
                                 fallback=pending,**kw)
        repo=self.stores['other']
        with state.exclusive(self.root):
            self.assertEqual(retain()['plan'],dict(origin=[],other=['d'*64]))
            for options in (dict(apply=True),dict(approve=lambda p:True),
                            dict(apply=True,approve=lambda p:1)):
                with self.assertRaises(ValueError):
                    retain(**options)
            repo.raw.assert_not_called()
            self.inventory(['a'],['b'])
            approve=Mock(return_value=True)
            with self.assertRaisesRegex(ValueError,'missing direct'):
                retain(apply=True,approve=approve)
            approve.assert_not_called()
            self.inventory(['a'],['d','b'])
            with self.assertRaisesRegex(ValueError,'retention drift'):
                retain(apply=True,approve=approve)
            repo.raw.reset_mock()
            rows=repo.snapshots.return_value
            repo.snapshots.side_effect=[rows,rows,rows[1:]]
            def allow(plan):
                repo.raw.assert_not_called()
                self.assertEqual(plan,dict(origin=(),other=('d'*64,)))
                plan.clear()
                return True
            result=retain(apply=True,approve=allow)
            repo.raw.assert_called_once_with('forget','d'*64,consume=backup.discard)
        self.assertEqual(result,dict(plan=dict(origin=[],other=['d'*64]),points=points,direct=[]))
        self.assertEqual(state.encode([points,pending]),original)
        self.assertEqual({p.name:p.read_bytes() for p in self.root.iterdir()},before)

    def test_confirm_then_retain(self):
        self.fallback()
        self.stores['other'].verify.side_effect=[None,ValueError,None,None]
        state1=self.engine.tick(11)
        self.assertIn('reconcile',state1['faults'])
        self.assertTrue(state1['fallback'])
        with self.assertRaises(ValueError):
            self.engine.cleanup()
        state2=self.engine.tick(21)
        self.assertFalse(state2.get('fallback'))
        self.assertFalse(state2['faults'])
        self.assertEqual(state2['direct'][0]['id'],'d'*64)
        before=self.engine.file.read_bytes()
        self.assertEqual(self.engine.cleanup()['other'],['d'*64])
        self.assertEqual(before,self.engine.file.read_bytes())
        self.cfg['cleanup']=True
        with self.assertRaisesRegex(ValueError,'retention drift'):
            self.engine.cleanup(apply=True)
        self.assertEqual(before,self.engine.file.read_bytes())

    def test_unknown_or_missing_blocks_reconciliation(self):
        self.fallback()
        for now,ids in [(11,['b']),(21,['d','b','f'])]:
            self.inventory(['a'],ids)
            result=self.engine.tick(now)
            self.assertTrue(result['fallback'])
            self.assertIn('reconcile',result['faults'])
            with self.assertRaises(ValueError):
                self.engine.cleanup()
        self.stores['other'].raw.assert_not_called()

    def test_pending_copy_protects_direct_upload(self):
        self.fallback()
        self.stores['other'].copy.side_effect=[TimeoutError,'b'*64]
        self.assertTrue(self.engine.tick(11)['fallback'])
        self.stores['other'].verify.assert_not_called()
        self.assertFalse(self.engine.tick(12,deliver_only=True).get('fallback'))

    def test_compact_only_after_last_copy(self):
        self.cfg['cleanup']=True
        self.stores['origin'].backup.side_effect=['c'*64,'a'*64]
        self.stores['other'].copy.side_effect=['d'*64,'b'*64]
        self.engine.tick(1)
        self.engine.tick(86401)
        self.inventory(['c','a'],['d','b'])
        other=self.stores['other']
        other.preview.return_value={'keep':other.snapshots.return_value,'remove':[]}
        primary=self.stores['origin']
        primary.snapshots.side_effect=[primary.snapshots.return_value,primary.snapshots.return_value[1:]]
        self.engine.cleanup(apply=True)
        self.assertEqual(len(self.engine.status()['points']),2)
        primary.snapshots.side_effect=None
        self.inventory(['a'],['d','b'])
        other.snapshots.side_effect=[other.snapshots.return_value,other.snapshots.return_value[1:]]
        self.engine.cleanup(apply=True)
        self.assertEqual([r['id'] for r in self.engine.status()['points']],['a'*64])

    def test_untracked_review(self):
        self.engine.tick(1)
        self.inventory(['f','a'],['b'])
        before=self.engine.file.read_bytes()
        with self.assertRaisesRegex(ValueError,'untracked point'):
            self.engine.cleanup()
        self.assertEqual([(r['store'],r['id']) for r in self.engine.untracked()],[('origin','f'*64)])
        for store,snap in [('origin','f'),('origin','a'*64),('other','f'*64)]:
            with self.assertRaises(ValueError):
                self.engine.accept_untracked(store,confirm=snap)
        stray=self.stores['origin'].snapshots.return_value[0]
        for extra in (dict(hostname='foreign'),dict(tags=['unknown']),dict(original='d'*64)):
            with patch.dict(stray,extra),self.assertRaises(ValueError):
                self.engine.accept_untracked('origin',confirm='f'*64)
        self.assertEqual(before,self.engine.file.read_bytes())
        self.engine.accept_untracked('origin',confirm='f'*64)
        self.assertFalse(self.engine.untracked())
        self.assertEqual(self.engine.cleanup(),dict(origin=['f'*64],other=[]))
        self.assertEqual(self.engine.status()['points'][0]['id'],'a'*64)
        self.stores['origin'].raw.assert_not_called()

    def test_bad_copy_origin_does_not_release_fallback(self):
        self.fallback()
        self.stores['other'].snapshots.return_value[-1]['original']='e'*64
        result=self.engine.tick(11)
        self.assertIn('reconcile',result['faults'])
        self.assertTrue(result['fallback'])
        self.assertFalse(result.get('direct'))

    def test_failed_alternates_do_not_adopt_unknown_data(self):
        self.stores['origin'].backup.side_effect=[TimeoutError,'a'*64]
        self.stores['other'].backup.side_effect=TimeoutError
        self.assertFalse(self.engine.tick(1).get('fallback'))
        self.engine.tick(11)
        self.inventory(['a'],['f','b'])
        with self.assertRaisesRegex(ValueError,'untracked point'):
            self.engine.cleanup()

    def test_interrupted_reconciliation_retries(self):
        self.fallback()
        self.stores['other'].verify.side_effect=SystemExit
        with self.assertRaises(SystemExit):
            self.engine.tick(11)
        self.assertTrue(self.engine.status()['fallback'])
        self.stores['other'].verify.side_effect=None
        after=self.engine.tick(12)
        self.assertFalse(after.get('fallback'))
        self.assertFalse(after['faults'])
        self.assertEqual(len(after['direct']),1)
