"""Incremental, disposable SQLite index of the existing bounded Nginx log views.

Only sanitized parser output is stored; no raw lines, queries or credentials.
Failed indexing falls back to the existing reader. The source logs are never
modified, and disappearing sources are not represented as current coverage.
"""
import datetime as dt
import hashlib
import os
from pathlib import Path
import sqlite3
import threading
import time
from contextlib import closing

MAX_TAIL_BYTES = 30_000_000
MAX_ROWS = 1_500_000
MAX_FILES = 256
MAX_DB_BYTES = 512 * 1024 * 1024


class IndexLimit(OSError):
    pass


class PersistentLogIndex:
    def __init__(self, path, max_lines=50000, max_rows=MAX_ROWS, max_files=MAX_FILES):
        self.path = Path(path)
        self.max_lines = max_lines
        self.max_rows = max_rows
        self.max_files = max_files
        self.lock = threading.RLock()
        self.metrics = dict(hits=0, misses=0, incremental_updates=0,
                            parsed_rows=0, fallback_reads=0, ingestion_runs=0,
                            ingestion_cpu_ms=0.0, ingestion_wall_ms=0.0,
                            last_ingestion_cpu_ms=None, last_ingestion_wall_ms=None,
                            last_error=None)
        self.initialized = False

    @staticmethod
    def signature(s):
        return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

    def _connect(self):
        # The production directory is installed as statusdash-owned; never
        # create arbitrary parents or silently replace an unreadable database.
        db = sqlite3.connect(self.path, timeout=5)
        try:
            db.execute('PRAGMA foreign_keys=ON')
            db.execute('PRAGMA busy_timeout=5000')
            pages = MAX_DB_BYTES // db.execute('PRAGMA page_size').fetchone()[0]
            db.execute(f'PRAGMA max_page_count={pages}')
            db.execute('PRAGMA journal_size_limit=8388608')
            db.execute('PRAGMA synchronous=NORMAL')
            if not self.initialized:
                os.chmod(self.path, 0o600)
                db.execute('PRAGMA journal_mode=WAL')
                db.executescript("""
                    CREATE TABLE IF NOT EXISTS files (
                        path TEXT PRIMARY KEY, dev INTEGER, ino INTEGER, size INTEGER,
                        mtime INTEGER, ctime INTEGER, offset INTEGER, checkpoint BLOB,
                        count INTEGER, line_limit INTEGER
                    );
                    CREATE TABLE IF NOT EXISTS rows (
                        source TEXT NOT NULL REFERENCES files(path) ON DELETE CASCADE,
                        seq INTEGER NOT NULL, stamp TEXT, ip TEXT, method TEXT,
                        target TEXT, status INTEGER, probe INTEGER, bytes INTEGER,
                        PRIMARY KEY(source, seq)
                    ) WITHOUT ROWID;
                    CREATE INDEX IF NOT EXISTS rows_ip_time ON rows(ip, stamp);
                    CREATE INDEX IF NOT EXISTS rows_time ON rows(stamp);
                """)
                self.initialized = True
            return db
        except BaseException:
            db.close()
            raise

    @staticmethod
    def _checkpoint(f, offset):
        start = max(0, offset - 128)
        f.seek(start)
        return hashlib.sha256(f.read(offset - start)).digest()

    def _active(self, path, sig, old, parse):
        """Read a fixed extent, waiting for a newline before indexing its record."""
        with open(path, 'rb') as f:
            actual = self.signature(os.fstat(f.fileno()))
            if actual[:2] != sig[:2]:
                raise OSError('Log rotated before indexing')
            size = actual[2]
            append = (old is not None and old[:2] == actual[:2]
                      and size > old[2] and old[5] <= size
                      and size - old[5] <= MAX_TAIL_BYTES
                      and old[8] == self.max_lines
                      and self._checkpoint(f, old[5]) == old[6])
            start = old[5] if append else max(0, size - MAX_TAIL_BYTES)
            f.seek(start)
            data = f.read(size - start)
            if len(data) != size - start:
                raise OSError('Log truncated during indexing')
            # A bounded bootstrap can begin mid-record; skip only that fragment.
            if not append and start:
                f.seek(start-1)
                if f.read(1) != b'\n':
                    first = data.find(b'\n')
                    drop = len(data) if first < 0 else first + 1
                    start += drop
                    data = data[drop:]
            end = data.rfind(b'\n') + 1
            offset = start + end
            entries = data[:end].split(b'\n')[:-1]
            if len(entries) > self.max_lines:
                dropped = len(entries) - self.max_lines
                start += sum(len(x)+1 for x in entries[:dropped])
                entries = entries[dropped:]
            records = []
            for raw in entries:
                records.append(self._record(path, start, parse(raw.rstrip(b'\r').decode('utf8','replace'))))
                start += len(raw)+1
            checkpoint = self._checkpoint(f, offset)
            # Appends while reading are fine; next sync picks up the new suffix.
            # A destructive rewrite or inode replacement is not a valid snapshot.
            final = self.signature(os.fstat(f.fileno()))
            if final[:2] != actual[:2] or final[2] < size or (final[2] == size and final != actual):
                raise OSError('Log changed during indexing')
            return actual, offset, checkpoint, records, append

    @staticmethod
    def _record(path, seq, row):
        if not row:
            return (path, seq, None, None, None, None, None, None, None)
        return (path, seq, row['when'].isoformat(), row['ip'], row['method'],
                row['path'], row['status'], int(row['probe_like']),
                min(int(row['bytes']), 2**63-1))

    def _sync(self, db, path, lines, parse):
        sig = self.signature(os.stat(path))
        old = db.execute('SELECT dev,ino,size,mtime,ctime,offset,checkpoint,count,line_limit FROM files WHERE path=?',(path,)).fetchone()
        if old and old[:5] == sig and old[8] == self.max_lines:
            self.metrics['hits'] += 1
            return
        start_wall, start_cpu = time.monotonic(), time.thread_time()
        self.metrics['ingestion_runs'] += 1
        try:
            if path.endswith('.gz'):
                records = []
                for n, raw in enumerate(lines(path)):
                    if n >= self.max_rows:
                        raise IndexLimit('Archive exceeds index row budget')
                    records.append(self._record(path,n,parse(raw)))
                if self.signature(os.stat(path)) != sig:
                    raise OSError('Archive changed during indexing')
                offset, checkpoint, append = 0, b'', False
            else:
                sig, offset, checkpoint, records, append = self._active(path,sig,old,parse)
            other_rows, other_files = db.execute(
                'SELECT COALESCE(SUM(count),0), COUNT(*) FROM files WHERE path!=?',(path,)).fetchone()
            # Never cycle through evictions: over-budget sources remain readable
            # via the bounded fallback instead of displacing stable archives.
            count_upper = (old[7] if append else 0) + len(records)
            if not path.endswith('.gz'):
                count_upper = min(count_upper, self.max_lines)
            if other_files >= self.max_files or other_rows + count_upper > self.max_rows:
                raise IndexLimit('Log index capacity exceeded')
            with db:
                if not append:
                    db.execute('DELETE FROM files WHERE path=?',(path,))
                db.execute('''INSERT INTO files VALUES (?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(path) DO UPDATE SET dev=excluded.dev,ino=excluded.ino,
                    size=excluded.size,mtime=excluded.mtime,ctime=excluded.ctime,
                    offset=excluded.offset,checkpoint=excluded.checkpoint,
                    line_limit=excluded.line_limit''',
                    (path,*sig,offset,checkpoint,0,self.max_lines))
                db.executemany('INSERT OR REPLACE INTO rows VALUES (?,?,?,?,?,?,?,?,?)', records)
                count = (old[7] if append else 0) + len(records)
                if not path.endswith('.gz'):
                    count -= db.execute('DELETE FROM rows WHERE source=? AND seq<?',
                                        (path,max(0,sig[2]-MAX_TAIL_BYTES))).rowcount
                    excess = count-self.max_lines
                    if excess > 0:
                        cutoff = db.execute('SELECT seq FROM rows WHERE source=? ORDER BY seq LIMIT 1 OFFSET ?',
                                            (path,excess-1)).fetchone()
                        if cutoff:
                            count -= db.execute('DELETE FROM rows WHERE source=? AND seq<=?',(path,cutoff[0])).rowcount
                db.execute('UPDATE files SET count=? WHERE path=?',(count,path))
            self.metrics['incremental_updates' if append else 'misses'] += 1
            self.metrics['parsed_rows'] += len(records)
        finally:
            wall = (time.monotonic()-start_wall)*1000
            cpu = (time.thread_time()-start_cpu)*1000
            self.metrics['last_ingestion_wall_ms'] = round(wall,2)
            self.metrics['last_ingestion_cpu_ms'] = round(cpu,2)
            self.metrics['ingestion_wall_ms'] += wall
            self.metrics['ingestion_cpu_ms'] += cpu

    def read(self, path, lines, parse):
        path = os.fspath(path)
        # Use the same connection to sync and begin a read while holding the
        # lock. A WAL cursor retains that snapshot even if another caller
        # reconciles files while we yield, and avoids a second connection for
        # each source on every analysis pass.
        db = None
        emitted = False
        try:
            with self.lock:
                db = self._connect()
                self._sync(db,path,lines,parse)
                cursor = db.execute(
                    'SELECT stamp,ip,method,target,status,probe,bytes FROM rows WHERE source=? ORDER BY seq',(path,))
            for stamp,ip,method,target,status,probe,nbytes in cursor:
                row = None if stamp is None else {
                    'when':dt.datetime.fromisoformat(stamp),'ip':ip,'method':method,
                    'path':target,'status':status,'probe_like':bool(probe),'bytes':nbytes}
                emitted = True
                yield row
        except (OSError, sqlite3.Error, EOFError, ValueError) as exc:
            # Never emit a full raw-source fallback after yielding indexed
            # rows, as this would duplicate requests in the aggregates.
            if emitted:
                raise OSError('Log index read failed') from exc
            with self.lock:
                self.metrics['fallback_reads'] += 1
                self.metrics['last_error'] = type(exc).__name__
        else:
            return
        finally:
            if db is not None:
                db.close()
        yield from (parse(raw) for raw in lines(path))

    def reconcile(self, paths):
        """Forget derived rows for absent/rotated-away sources, never source data."""
        paths = set(map(os.fspath, paths))
        try:
            with self.lock, closing(self._connect()) as db, db:
                for (path,) in db.execute('SELECT path FROM files').fetchall():
                    if path not in paths:
                        db.execute('DELETE FROM files WHERE path=?',(path,))
        except (OSError, sqlite3.Error) as exc:
            with self.lock:self.metrics['last_error'] = type(exc).__name__

    def stats(self):
        with self.lock:
            data = {**self.metrics,'backend':'sqlite-incremental','cached_rows':0,
                    'cached_files':0,'max_rows':self.max_rows,'max_files':self.max_files}
            if self.initialized:
                try:
                    with closing(self._connect()) as db:
                        data['cached_rows'],data['cached_files'] = db.execute('SELECT COALESCE(SUM(count),0),COUNT(*) FROM files').fetchone()
                    data['database_bytes'] = sum(p.stat().st_size for p in (
                        self.path,Path(str(self.path)+'-wal'),Path(str(self.path)+'-shm')) if p.exists())
                except (OSError,sqlite3.Error) as exc:
                    data['last_error'] = type(exc).__name__
            for k in ('ingestion_wall_ms','ingestion_cpu_ms'):
                data[k] = round(data[k],2)
            return data
