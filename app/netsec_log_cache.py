"""Bounded in-process cache of sanitized, parsed log rows, never raw HTTP lines."""
import collections
import os
import threading

MAX_ROWS = 100000
MAX_FILES = 16

class ParsedLogCache:
    def __init__(self, max_rows=MAX_ROWS, max_files=MAX_FILES):
        self.max_rows=max_rows
        self.max_files=max_files
        self.rows=0
        self.hits=0
        self.misses=0
        self.entries=collections.OrderedDict()
        self.lock=threading.Lock()

    @staticmethod
    def signature(path):
        s=os.stat(path)
        return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)

    def read(self,path,lines,parse):
        sig=self.signature(path)
        with self.lock:
            entry=self.entries.get(path)
            if entry and entry[0]==sig:
                self.entries.move_to_end(path)
                cached=entry[1]
                self.hits+=1
            else:
                cached=None
                self.misses+=1
        if cached is not None:
            yield from cached
            return
        # Preserve the original read limits, ordering, invalid rows and errors.
        # If a large file exceeds the cache budget, keep streaming without caching.
        buffer=[]
        for raw in lines(path):
            row=parse(raw)
            if buffer is not None:
                if len(buffer)>=self.max_rows:
                    buffer=None
                else:
                    buffer.append(row)
            yield row
        if buffer is None:return
        try:
            if self.signature(path)!=sig:return
        except OSError:return
        cached=tuple(buffer)
        with self.lock:
            old=self.entries.pop(path,None)
            if old:self.rows-=len(old[1])
            while self.entries and (self.rows+len(cached)>self.max_rows or len(self.entries)>=self.max_files):
                _,evicted=self.entries.popitem(last=False)
                self.rows-=len(evicted[1])
            if self.max_files>0 and len(cached)<=self.max_rows:
                self.entries[path]=(sig,cached)
                self.rows+=len(cached)

    def stats(self):
        with self.lock:
            return {'hits':self.hits,'misses':self.misses,'cached_rows':self.rows,'cached_files':len(self.entries),'max_rows':self.max_rows,'max_files':self.max_files}
