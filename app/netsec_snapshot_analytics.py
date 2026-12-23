"""Shared rolling traffic calculations: each sanitized row belongs to one band.

All four time windows and both operator scopes are derived from disjoint
age bands, rather than traversing and parsing the same files for each window.
"""
from collections import Counter
import datetime as dt
import heapq

PERIOD_HOURS = {'1h':1,'24h':24,'7d':168,'14d':336}
COUNTERS = ('codes','ips','paths','methods','probes','hours','hours_probe',
            'hours_errors','days','days_probe','days_errors')


def _push(heap, entry, limit):
    if len(heap)<limit:
        heapq.heappush(heap,entry)
    elif entry[:2]>heap[0][:2]:
        heapq.heapreplace(heap,entry)


class Band:
    def __init__(self):
        for name in COUNTERS:setattr(self,name,Counter())
        self.total=0
        self.recent=[]
        self.recent_probes=[]

    def add(self,row,seq):
        self.total+=1
        stamp=row['when'];day=stamp.date();hour=(day,stamp.hour)
        ip=row['ip'];probe=row['probe_like'];status=row['status']
        self.codes[status]+=1
        self.ips[ip]+=1
        self.paths[row['path']]+=1
        self.methods[row['method']]+=1
        self.hours[hour]+=1;self.days[day]+=1
        if probe:
            self.probes[ip]+=1;self.hours_probe[hour]+=1;self.days_probe[day]+=1
        if status>=500:
            self.hours_errors[hour]+=1;self.days_errors[day]+=1
        item=(stamp,seq,row)
        _push(self.recent,item,120)
        if probe:_push(self.recent_probes,item,80)

    def merge(self,other):
        self.total+=other.total
        for name in COUNTERS:getattr(self,name).update(getattr(other,name))
        for item in other.recent:_push(self.recent,item,120)
        for item in other.recent_probes:_push(self.recent_probes,item,80)

    def copy(self):
        result=Band()
        result.merge(self)
        return result

    @staticmethod
    def records(heap):
        return [{'time':stamp.isoformat(),'ip':row['ip'],'method':row['method'],
                 'path':row['path'],'status':row['status'],'probe_like':row['probe_like']}
                for stamp,seq,row in sorted(heap,reverse=True)]


class RollingTraffic:
    def __init__(self,now,friendly_ips):
        self.now=now
        self.floors=[now-dt.timedelta(hours=h) for h in PERIOD_HOURS.values()]
        self.ceiling=now+dt.timedelta(minutes=3)
        self.friendly=friendly_ips
        self.bands={k:[Band() for _ in self.floors] for k in ('unknown','friendly')}
        self.sequence=0

    def add(self,row):
        if not row:return
        when=row['when']
        if when<self.floors[-1] or when>self.ceiling:return
        for i,floor in enumerate(self.floors):
            if when>=floor:break
        self.sequence+=1
        scope='friendly' if row['ip'] in self.friendly else 'unknown'
        self.bands[scope][i].add(row,self.sequence)

    def aggregate(self):
        """Yield one window at a time; do not retain eight large counter copies."""
        for scope in ('unknown','all'):
            groups=('unknown','friendly') if scope=='all' else ('unknown',)
            history=Band()
            daily=Band()
            for group in groups:
                for band in self.bands[group]:
                    for name in ('days','days_probe','days_errors'):
                        getattr(daily,name).update(getattr(band,name))
                history.merge(self.bands[group][0])
            hour=history.copy()
            for i,window in enumerate(PERIOD_HOURS):
                if i:
                    for group in groups:history.merge(self.bands[group][i])
                yield scope,window,history,hour,daily if window=='24h' else history


def traffic_fields(band, hour, daily, now, window):
    hours=[]
    for h in reversed(range(2 if window=='1h' else 24)):
        key=now.replace(minute=0,second=0,microsecond=0)-dt.timedelta(hours=h)
        bucket=(key.date(),key.hour)
        hours.append({'time':key.isoformat(),'requests':band.hours[bucket],
                      'probes':band.hours_probe[bucket],'errors':band.hours_errors[bucket]})
    days=[]
    for i in reversed(range(PERIOD_HOURS[window]//24+1 if window in ('7d','14d') else 14)):
        key=(now-dt.timedelta(days=i)).date()
        days.append({'date':key.isoformat(),'requests':daily.days[key],
                     'probes':daily.days_probe[key],'errors':daily.days_errors[key]})
    last_hour={'probe_source_count':len(hour.probes)}
    if hour.total:last_hour['requests']=hour.total
    if hour.probes:last_hour['probe_like_requests']=sum(hour.probes.values())
    errors=sum(n for k,n in hour.codes.items() if k>=500)
    if errors:last_hour['http_5xx']=errors
    return {'requests':band.total,'unique_ips':len(band.ips),'http_401':band.codes[401],
            'http_403':band.codes[403],'http_404':band.codes[404],
            'http_5xx':sum(n for k,n in band.codes.items() if k>=500),
            'probe_like_requests':sum(band.probes.values()),
            'status_codes':[{'status':k,'count':v} for k,v in band.codes.most_common(16)],
            'top_ips':[{'ip':k,'requests':v} for k,v in band.ips.most_common(15)],
            'top_paths':[{'path':k,'requests':v} for k,v in band.paths.most_common(20)],
            'probe_sources':[{'ip':k,'requests':v} for k,v in band.probes.most_common(15)],
            'methods':[{'method':k,'count':v} for k,v in band.methods.most_common(10)],
            'recent_requests':Band.records(band.recent),'recent_probes':Band.records(band.recent_probes),
            'hourly':hours,'daily':days,'last_hour':last_hour}
