"""Regression tests for demand-driven, incremental sanitized traffic analysis."""
from contextlib import closing
import datetime as dt
import gzip
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'app'))
from netsec_log_index import PersistentLogIndex
from netsec_snapshot_analytics import RollingTraffic, PERIOD_HOURS, traffic_fields

UTC=dt.timezone.utc

class IncrementalIndex(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.db=self.root/'index.sqlite'
        self.log=self.root/'access.log'
        self.calls=[]
        self.cache=PersistentLogIndex(self.db,max_lines=3)

    def parse(self,raw):
        self.calls.append(raw)
        text=raw.strip()
        if text=='invalid':return None
        return {'when':dt.datetime(2026,12,1,tzinfo=UTC),'ip':'192.0.2.1','method':'GET',
                'path':'/'+text.split('?')[0],'status':200,'probe_like':False,'bytes':1}

    def lines(self,path):
        if str(path).endswith('.gz'):
            with gzip.open(path,'rt') as f:yield from f
        else:
            yield from Path(path).read_text().splitlines()[-3:]

    def read(self,path=None):
        return [r['path'] if r else None for r in self.cache.read(path or self.log,self.lines,self.parse)]

    def test_append_partial_bounded_restart_and_no_raw_query(self):
        self.log.write_text('a?secret=abc\nb\npartial')
        self.assertEqual(self.read(),['/a','/b'])
        self.assertEqual(len(self.calls),2)
        self.assertEqual(self.read(),['/a','/b'])
        self.assertEqual(len(self.calls),2)
        with self.log.open('a') as f:f.write('-complete\nc\n')
        self.assertEqual(self.read(),['/b','/partial-complete','/c'])
        self.assertEqual(len(self.calls),4)
        self.assertEqual(self.cache.stats()['incremental_updates'],1)
        self.assertEqual(self.cache.stats()['cached_rows'],3)
        self.cache=PersistentLogIndex(self.db,max_lines=3)
        self.assertEqual(self.read(),['/b','/partial-complete','/c'])
        self.assertEqual(len(self.calls),4)
        self.assertEqual(self.cache.stats()['hits'],1)
        self.assertEqual(self.db.stat().st_mode&0o777,0o600)
        self.assertNotIn(b'secret=abc',self.db.read_bytes())

    def test_rotation_truncate_rewrite_and_gzip(self):
        self.log.write_text('a\nb\n')
        self.assertEqual(self.read(),['/a','/b'])
        old=self.root/'access.log.1'
        self.log.rename(old)
        self.log.write_text('new\n')
        self.assertEqual(self.read(),['/new'])
        self.assertEqual(self.read(old),['/a','/b'])
        # Same inode, same size, different contents.
        self.log.write_text('alt\n')
        self.assertEqual(self.read(),['/alt'])
        # Rewrite then grow past the old size: the checkpoint must reject append.
        self.log.write_text('different\nmore\n')
        self.assertEqual(self.read(),['/different','/more'])
        archive=self.root/'access.log.2.gz'
        with gzip.open(archive,'wt') as f:f.write('archive\ninvalid\n')
        self.assertEqual(self.read(archive),['/archive',None])
        n=len(self.calls)
        self.assertEqual(self.read(archive),['/archive',None])
        self.assertEqual(len(self.calls),n)
        self.cache.reconcile([self.log])
        self.assertEqual(self.cache.stats()['cached_files'],1)
        self.assertTrue(old.exists())
        self.assertTrue(archive.exists())

    def test_capacity_falls_back_without_evicting_archive(self):
        self.cache=PersistentLogIndex(self.db,max_lines=3,max_rows=2,max_files=1)
        self.log.write_text('a\nb\n')
        other=self.root/'other.log';other.write_text('c\n')
        self.assertEqual(self.read(),['/a','/b'])
        self.assertEqual(self.read(other),['/c'])
        self.assertEqual(self.cache.stats()['fallback_reads'],1)
        calls=len(self.calls)
        self.assertEqual(self.read(),['/a','/b'])
        self.assertEqual(len(self.calls),calls)

    def test_one_connection_and_stable_reader_during_reconcile(self):
        self.log.write_text('a\nb\nc\n')
        with patch.object(self.cache,'_connect',wraps=self.cache._connect) as connect:
            reader=self.cache.read(self.log,self.lines,self.parse)
            self.assertEqual(next(reader)['path'],'/a')
            self.assertEqual(connect.call_count,1)
            # A concurrent reconcile may discard derived rows, but the open
            # WAL reader must retain the generation it began reading.
            self.cache.reconcile([])
            self.assertEqual([r['path'] for r in reader],['/b','/c'])
        self.assertEqual(self.read(),['/a','/b','/c'])

    def test_unavailable_index_falls_back_to_original_source(self):
        self.cache=PersistentLogIndex(self.root/'missing'/'index.sqlite')
        self.log.write_text('a\n')
        self.assertEqual(self.read(),['/a'])
        self.assertEqual(self.cache.stats()['fallback_reads'],1)
        self.assertIsNotNone(self.cache.stats()['last_error'])

class SharedAnalytics(unittest.TestCase):
    def test_exact_windows_scopes_boundary_and_history(self):
        now=dt.datetime(2026,12,23,12,30,tzinfo=UTC)
        rolling=RollingTraffic(now,{'192.0.2.8'})
        # One record per range, a friendly event, exact cutoff and one too old.
        rows=[]
        for i,age in enumerate([0.2,1,1.1,24,24.1,168,168.1,336,336.1,-0.1,0.5]):
            ip='192.0.2.8' if i==10 else '192.0.2.9'
            row={'when':now-dt.timedelta(hours=age),'ip':ip,'path':'/p'+str(i),
                 'status':500 if i==0 else 200,'method':'GET','probe_like':i==0,'bytes':1}
            rows.append(row);rolling.add(row)
        seen={}
        for scope,window,band,hour,daily in rolling.aggregate():
            d=traffic_fields(band,hour,daily,now,window)
            expected=[r for r in rows if now-dt.timedelta(hours=PERIOD_HOURS[window])<=r['when']<=now+dt.timedelta(minutes=3)
                      and (scope=='all' or r['ip']!='192.0.2.8')]
            self.assertEqual(d['requests'],len(expected))
            self.assertEqual(d['http_5xx'],1)
            self.assertEqual(d['probe_like_requests'],1)
            self.assertEqual(d['recent_requests'][0]['path'],'/p0')
            self.assertEqual(d['last_hour']['requests'],3 if scope=='all' else 2)
            seen[scope,window]=d
        self.assertEqual(len(seen),8)
        self.assertGreater(sum(x['requests'] for x in seen['all','24h']['daily']),seen['all','24h']['requests'])

class DashboardIntegration(unittest.TestCase):
    def test_shared_generation_and_no_idle_history(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            log=root/'access.log'
            now=dt.datetime.now(UTC).strftime('%d/%b/%Y:%H:%M:%S +0000')
            log.write_text(f'8.8.8.8 - - [{now}] "GET /index?private=1 HTTP/1.1" 200 17 "-" "-"\n')
            config=root/'config.json'
            config.write_text(json.dumps({'access_log_globs':[str(log)],'services':[],'geoip_db':str(root/'none')}))
            with patch.dict(os.environ,{'STATUS_CONFIG':str(config),'NETSEC_LOG_INDEX':str(root/'index.sqlite')}):
                spec=importlib.util.spec_from_file_location('netsec_dashboard_v176',ROOT/'app/app.py')
                app=importlib.util.module_from_spec(spec);spec.loader.exec_module(app)
            with patch.object(app.NI,'friendly_set',return_value=set()),patch.object(app.NI,'public_metadata',return_value={}):
                # Health sampling must not implicitly parse any traffic history.
                rt,_=app.health_runtime()
                self.assertEqual(rt['snapshot_performance']['snapshot_rebuilds'],0)
                self.assertFalse((root/'index.sqlite').exists())
                for window in PERIOD_HOURS:
                    for scope in ('all','unknown'):
                        result=app.snapshot(scope,window=window)
                        self.assertEqual(result['traffic']['requests'],1)
                        self.assertEqual(result['traffic']['recent_requests'][0]['path'],'/index')
                self.assertEqual(app.COMPONENT_METRICS['snapshot_rebuilds'],1)
                self.assertEqual(app.PARSED_LOGS.stats()['parsed_rows'],1)
                self.assertEqual(app.PARSED_LOGS.stats()['misses'],1)
                app.CACHE['at']-=app.CACHE_SECONDS+1
                with log.open('a') as f:f.write(f'8.8.8.8 - - [{now}] "GET /second HTTP/1.1" 200 10 "-" "-"\n')
                self.assertEqual(app.snapshot('all',window='14d')['traffic']['requests'],2)
                self.assertEqual(app.PARSED_LOGS.stats()['parsed_rows'],2)
                self.assertEqual(app.PARSED_LOGS.stats()['incremental_updates'],1)

    def test_geo_cache_invalidation(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);config=root/'config.json';geo=root/'geo.sqlite'
            config.write_text(json.dumps({'access_log_globs':[],'geoip_db':str(geo)}))
            with patch.dict(os.environ,{'STATUS_CONFIG':str(config),'NETSEC_LOG_INDEX':str(root/'index.sqlite')}):
                spec=importlib.util.spec_from_file_location('netsec_geo_v176',ROOT/'app/app.py')
                app=importlib.util.module_from_spec(spec);spec.loader.exec_module(app)
            def write(db,country):
                with closing(sqlite3.connect(db)) as conn, conn:
                    conn.execute('CREATE TABLE ip_ranges(family,start_ip,end_ip,country)')
                    addr=b'\0'*12+b'\x08\x08\x08\x08'
                    conn.execute('INSERT INTO ip_ranges VALUES(?,?,?,?)',(4,addr,addr,country))
            write(geo,'CA')
            self.assertEqual(app._country('8.8.8.8'),'CA')
            self.assertEqual(app._country('8.8.8.8'),'CA')
            self.assertEqual(app._country_cached.cache_info().hits,1)
            newer=root/'new.sqlite';write(newer,'US');newer.replace(geo)
            app.GEO_SOURCE['until']=0
            self.assertEqual(app._country('8.8.8.8'),'US')
