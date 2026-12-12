"""Explicit foreground scheduler; no enrollment, service or collection on import."""
import argparse
from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import signal
import threading
import time
import os
import tempfile

from .delivery import DeliveryConfig
from .local_storage import load_existing_identity
from .models import strict_json
from .policy import CollectionPolicy
from .queue import SnapshotQueue, QueueContext, QueueLimits, QueueFull, QueueIntegrityError
from .queue_security import QueueSecurity, ExclusiveQueueLock, _local_path, QueueBusy, DpapiProtector
from .queued_delivery import collect_and_queue
from .retry import RetryPolicy, retry_due
from .transport.https import WinHttpSnapshotTransport


@dataclass(frozen=True)
class RunnerSettings:
    delivery: DeliveryConfig
    queue_dir: Path
    control_dir: Path
    interval_seconds: int = 900
    poll_seconds: int = 30
    # Encrypt queued payloads at rest with DPAPI (service account scope). Windows only.
    protect_queue: bool = os.name == 'nt'

    def __post_init__(self):
        if not isinstance(self.delivery, DeliveryConfig) or self.delivery.output is not None:
            raise ValueError('Existing identity and private queue required')
        if type(self.interval_seconds) is not int or not 60 <= self.interval_seconds <= 86400:
            raise ValueError('Collection interval must be 60..86400')
        if type(self.poll_seconds) is not int or not 1 <= self.poll_seconds <= 60:
            raise ValueError('Polling interval must be 1..60')
        if type(self.protect_queue) is not bool or (self.protect_queue and os.name != 'nt'):
            raise ValueError('Queue protection requires Windows DPAPI')
        a,b=self.queue_dir.resolve(),self.control_dir.resolve()
        if a==b or a in b.parents or b in a.parents:
            raise ValueError('Separate non-nested control and spool required')


def load_settings(path):
    data = strict_json(_local_path(path).read_bytes())
    required = {'agent_id','client_id','endpoint_id','url','thumbprint','groups',
        'identity_file','queue_dir','control_dir','authorization_reference',
        'authorization_responsible','purpose','authorization_until',
        'authorized_collection','authorized_storage','authorized_transmission'}
    if not isinstance(data,dict) or not required<=data.keys() or data.keys()-required-{'interval_seconds','poll_seconds','protect_queue'}:
        raise ValueError('Complete runner configuration required')
    if any(data[k] is not True for k in ('authorized_collection','authorized_storage','authorized_transmission')):
        raise ValueError('Separate local authorization declarations required')
    if not isinstance(data['groups'],list) or len(set(data['groups']))!=len(data['groups']):
        raise ValueError('Explicit collection groups required')
    paths=[Path(data[k]) for k in ('identity_file','queue_dir','control_dir')]
    if not all(p.is_absolute() for p in paths):
        raise ValueError('Absolute local paths required')
    delivery=DeliveryConfig(paths[0],data['agent_id'],data['client_id'],data['endpoint_id'],
        data['url'],data['thumbprint'],CollectionPolicy(frozenset(data['groups'])),
        data['authorization_reference'],data['authorization_responsible'],data['purpose'],data['authorization_until'])
    return RunnerSettings(delivery,*paths[1:],data.get('interval_seconds',900),data.get('poll_seconds',30),
        data.get('protect_queue',os.name=='nt'))


class AgentRunner:
    def __init__(self,settings,*,retry_policy=None,limits=None,clock=time.time,sleep=time.sleep):
        if not isinstance(settings,RunnerSettings) or not callable(clock) or not callable(sleep):
            raise ValueError('Explicit runner settings required')
        self.settings=settings;self.retry_policy=retry_policy or RetryPolicy()
        self.limits=limits or QueueLimits();self.clock=clock;self.sleep=sleep
        self.protector=DpapiProtector() if settings.protect_queue else None

    def gate(self):
        config=self.settings.delivery;config.check_authorization_time()
        if load_existing_identity(_local_path(config.identity_file))!=config.agent_id:
            raise ValueError('Existing installation binding differs')

    def cycle(self,*,collectors=None,requester=None):
        self.gate();tick=self.clock()
        if type(tick) not in (int,float) or not math.isfinite(tick) or not 0<=tick<=253402000000:
            raise ValueError('Invalid scheduler clock')
        control=QueueSecurity().prepare(self.settings.control_dir)
        with ExclusiveQueueLock(control,QueueSecurity(),timeout=0):
            config=self.settings.delivery
            context=QueueContext(config.client_id,config.agent_id,config.endpoint_id,config.url)
            binding=hashlib.sha256(json.dumps([config.agent_id,config.client_id,config.endpoint_id,
                config.url,str(config.identity_file.resolve())],separators=(',',':')).encode()).hexdigest()
            path=control/'schedule.json'
            if path.exists():
                QueueSecurity().verify(path);state=strict_json(path.read_bytes())
                if (not isinstance(state,dict) or set(state)!={'version','binding','next_collection'}
                    or state['version']!=1 or state['binding']!=binding
                    or type(state['next_collection']) not in (float,int)
                    or not math.isfinite(state['next_collection']) or state['next_collection']<0):
                    raise ValueError('Existing scheduler state differs')
            else:
                state={'version':1,'binding':binding,'next_collection':0}
            metrics={'collected':0,'attempted':0,'acknowledged':0,'pending':0,'blocked':0,'purged':0,'collection_error':None}
            if tick>=state['next_collection']:
                # Reserve before collectors: restart cannot force another collection.
                state['next_collection']=tick+self.settings.interval_seconds
                with tempfile.NamedTemporaryFile(dir=control,prefix='.schedule-',delete=False) as stream:
                    pending=Path(stream.name);stream.write(json.dumps(state,sort_keys=True,separators=(',',':')).encode())
                    stream.flush();os.fsync(stream.fileno())
                try:
                    pending.replace(path)
                finally:
                    pending.unlink(missing_ok=True) # only this invocation's temporary file
                try:
                    collect_and_queue(config,self.settings.queue_dir,authorized_collection=True,
                        authorized_storage=True,collectors=collectors,limits=self.limits,payload_protector=self.protector)
                    metrics['collected']=1
                except (QueueFull,QueueBusy):
                    metrics['collection_error']='queue_unavailable'
                except Exception:
                    metrics['collection_error']='collection_failed'
            self.gate()
            arguments={'endpoint_id':config.endpoint_id,'expected_client_id':config.client_id,'max_bytes':self.limits.max_snapshot_bytes}
            if requester is not None:arguments['requester']=requester
            sender=WinHttpSnapshotTransport(config.url,config.thumbprint,**arguments)
            with SnapshotQueue(self.settings.queue_dir,context,self.limits,storage_authorization=config.check_authorization_time,
                               payload_protector=self.protector) as queue:
                send=lambda:retry_due(queue,sender,self.retry_policy,authorized=True,before_send=self.gate,clock=self.clock,max_items=1)
                metrics.update(send())
                # A one-shot task (every 15 min) must drain a backlog left by an outage, not send one
                # snapshot per run. Keep the 1-per-min_interval pace; a failure arms the cooldown and stops.
                for _ in range(queue.limits.max_items-1):
                    if not metrics['acknowledged']:break
                    self.sleep(self.retry_policy.min_interval_seconds)
                    more=send()
                    if not more['acknowledged']:
                        metrics['attempted']+=more['attempted'];break
                    metrics['attempted']+=more['attempted'];metrics['acknowledged']+=more['acknowledged']
                # The backend holds acknowledged snapshots; keeping them here would fill
                # max_items and stop collection. Corrupted entries are never purged.
                try:
                    metrics['purged']=queue.purge_acknowledged(authorized=True)
                except QueueIntegrityError:
                    metrics['purged']=0
                metrics['pending']=queue.connection.execute("SELECT count(*) FROM entries WHERE state='pending'").fetchone()[0]
                metrics['blocked']=queue.connection.execute("SELECT count(*) FROM retry_schedule WHERE stopped=1").fetchone()[0]
            return metrics

    def run(self,*,stop=None,cycles=None,on_cycle=None,stop_file=None):
        if cycles is not None and (type(cycles) is not int or not 1<=cycles<=10000):raise ValueError('Invalid cycle limit')
        stop_file=stop_file or self.settings.control_dir/'service.stop'
        runtime=QueueSecurity().prepare(self.settings.control_dir.with_name(self.settings.control_dir.name+'.runtime'))
        with ExclusiveQueueLock(runtime,QueueSecurity(),timeout=0):
            return self._run_loop(stop=stop,cycles=cycles,on_cycle=on_cycle,stop_file=stop_file)

    def _run_loop(self,*,stop,cycles,on_cycle,stop_file):
        stop=stop or threading.Event();count=0
        stop_paths=(stop_file,self.settings.control_dir.parent/'service.stop')
        def requested():return any(p is not None and _local_path(p).exists() for p in stop_paths)
        while not stop.is_set() and (cycles is None or count<cycles):
            if requested():break
            result=self.cycle()
            if on_cycle:on_cycle(result)
            count+=1
            if cycles is not None and count>=cycles:break
            deadline=time.monotonic()+self.settings.poll_seconds
            while not stop.is_set() and time.monotonic()<deadline:
                if requested():stop.set();break
                stop.wait(min(1,max(0,deadline-time.monotonic())))
        return count


def cycle_exit_code(metrics):
    """0 when the cycle collected (or had nothing due) and nothing is left undelivered; 3 otherwise.

    Lets a scheduled one-shot run show a failure in the task result instead of always 0."""
    return 3 if metrics.get('collection_error') or metrics.get('pending') else 0


def send_network_scan_file(config_path,audit_path,*,requester=None):
    """Send one completed network auditor scan (auditoria-completa.json) with this agent's mTLS identity."""
    from .delivery import send_network_scan
    settings=load_settings(config_path)
    path=_local_path(audit_path)
    if not path.is_file() or path.stat().st_size>64*1024*1024:raise ValueError('Audit result file required')
    return send_network_scan(settings.delivery,strict_json(path.read_bytes().decode('utf-8-sig')),requester=requester)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--check-config',action='store_true')
    parser.add_argument('--cycles',type=int)
    parser.add_argument('--stop-file',type=Path)
    parser.add_argument('--send-network-scan',type=Path,metavar='AUDITORIA_COMPLETA_JSON',
        help='Send one completed network auditor scan over this agent identity, then exit (no collection)')
    args=parser.parse_args(argv)
    if args.send_network_scan is not None:
        from .transport.https import DeliveryError
        if args.check_config or args.cycles is not None or args.stop_file is not None:
            parser.error('--send-network-scan cannot be combined with collection options')
        try:
            receipt=send_network_scan_file(args.config,args.send_network_scan)
        except DeliveryError as error:
            print(json.dumps({'event':'network_scan_not_sent','error':str(error),'retryable':error.retryable}));return 1
        except Exception:
            print(json.dumps({'event':'network_scan_not_sent','error':'invalid_configuration_or_audit'}));return 1
        print(json.dumps({'event':'network_scan_sent',**receipt}));return 0
    try:
        runner=AgentRunner(load_settings(args.config));runner.gate()
        if args.check_config:
            print(json.dumps({'status':'configuration_valid','collection_executed':False}));return 0
        stop=threading.Event()
        for name in ('SIGINT','SIGTERM'):signal.signal(getattr(signal,name),lambda *_:stop.set())
        last={}
        def report(data):
            last.clear();last.update(data);print(json.dumps({'event':'agent_cycle',**data}),flush=True)
        runner.run(stop=stop,cycles=args.cycles,stop_file=args.stop_file,on_cycle=report)
        return cycle_exit_code(last) if args.cycles is not None and last else 0
    except Exception:
        print(json.dumps({'event':'agent_error','error':'invalid_configuration_or_unavailable'}));return 1


if __name__=='__main__':
    raise SystemExit(main())

