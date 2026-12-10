"""Bounded Windows command execution and defensive normalization only."""
from dataclasses import fields
import os
from pathlib import Path
import platform
import subprocess
import threading

from .queries import QUERIES, MINIMIZED_IDENTITY_QUERY
from ..config import AgentConfig
from ..logging import collection_status
from ..models import CollectedField, CollectionStatus as Status, MAX_ITEMS, TYPES, check_value, now, timestamp
from ..models import BITLOCKER_STATES, FIREWALL_ACTIONS, MAX_ANTIVIRUS, SERVICE_START_TYPES, UAC_PROMPT_LEVELS, MAX_SERVICES, SERVICE_STATES, STARTUP_TYPES, UPDATE_STATES, strict_json


class CollectionError(Exception):
    def __init__(self, code, status=Status.COLLECTION_FAILED):
        self.code = code
        self.status = status
        super().__init__(code)


def build_command(name: str, config: AgentConfig, *, minimized_identity=False) -> list[str]:
    """Preserve zero/one/many rows across PowerShell pipeline enumeration."""
    query = selected_query(name, minimized_identity)
    system_root = Path(os.environ.get('SystemRoot', r'C:\Windows'))
    executable = system_root / 'System32' / 'WindowsPowerShell' / 'v1.0' / 'powershell.exe'
    expression = ('@(& {' + query.expression + '})' if query.list_type and not query.envelope else '& {' + query.expression + '}')
    script = (
        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "
        "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); "
        "try {$result=" + expression + "; "
        "$json=ConvertTo-Json -InputObject $result -Depth 5 -Compress; "
        f"if([Text.Encoding]::UTF8.GetByteCount($json) -gt {config.max_output_bytes}){{exit 22}}; "
        "[Console]::Write($json)} catch {"
        "if($_.CategoryInfo.Category -eq 'ObjectNotFound' -or $_.FullyQualifiedErrorId -like '*CommandNotFound*'){exit 20}; "
        "if($_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.Exception -is [UnauthorizedAccessException]){exit 21}; exit 23}"
    )
    return [str(executable), '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script]


def selected_query(name, minimized_identity=False):
    if type(minimized_identity) is not bool or (minimized_identity and name != 'identity'):
        raise ValueError('Invalid query selection')
    return MINIMIZED_IDENTITY_QUERY if minimized_identity else QUERIES[name]


def run_query(name: str, config: AgentConfig, *, minimized_identity=False):
    """Only a known query ID can reach PowerShell. Bound both output streams in memory."""
    query = selected_query(name, minimized_identity)
    command = build_command(name, config, minimized_identity=minimized_identity)
    buffers = [bytearray(), bytearray()]
    overflow = threading.Event()
    read_failed = threading.Event()
    timeout = config.update_timeout_seconds if query.timeout_group == 'updates' else config.timeout_seconds
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          shell=False, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0)) as process:
        def drain(stream, buffer):
            try:
                while True:
                    chunk = stream.read(4096)
                    if not chunk:
                        break
                    if len(buffer) + len(chunk) > config.max_output_bytes:
                        overflow.set()
                        process.kill()
                        break
                    buffer.extend(chunk)
            except OSError:
                read_failed.set()
        threads = [threading.Thread(target=drain, args=(stream, buffer), daemon=True)
                   for stream, buffer in zip((process.stdout, process.stderr), buffers)]
        for thread in threads:
            thread.start()
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            process.kill()
            process.wait(timeout=2)
            raise CollectionError('timeout') from exc
        finally:
            for thread in threads:
                thread.join(timeout=1)
        if any(thread.is_alive() for thread in threads) or read_failed.is_set():
            raise CollectionError('output_read_failed')
        if overflow.is_set() or process.returncode == 22:
            raise CollectionError('output_limit')
        if process.returncode:
            code = {20: 'source_unavailable', 21: 'permission_denied'}.get(process.returncode, 'windows_api_failed')
            raise CollectionError(code, Status.NOT_AVAILABLE if process.returncode == 20 else Status.COLLECTION_FAILED)
    try:
        return strict_json(buffers[0].decode('utf-8-sig'))
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise CollectionError('unexpected_output') from exc


def field(value, source, observed_at, expected):
    if value is None or (isinstance(value, str) and not value.strip()):
        return CollectedField(None, observed_at, source, Status.NOT_AVAILABLE)
    item = CollectedField(value, observed_at, source, Status.OK)
    check_value(item, expected)
    return item


class WindowsCollector:
    """One independently isolated query. Runner injection keeps tests offline."""
    def __init__(self, name, runner=run_query, system=platform.system, *, minimized_identity=False):
        if name not in QUERIES:
            raise ValueError('Unknown collector')
        self.name = name
        self.query = selected_query(name, minimized_identity)
        self.runner = (lambda name, config: run_query(name, config, minimized_identity=True)) if minimized_identity and runner is run_query else runner
        self.system = system
        self.source_diagnostics = None

    def unavailable(self, status, code=None):
        query = self.query
        observed_at = now()
        item = CollectedField(None, observed_at, query.source, status, code)
        if query.list_type:
            return {'status': item, 'items': ()}
        return {key: item for key in query.fields}

    def collect(self, config):
        self.source_diagnostics = None
        if self.system().lower() != 'windows':
            return self.unavailable(Status.NOT_APPLICABLE)
        query = self.query
        try:
            raw = self.runner(self.name, config)
            if self.name == 'software' and isinstance(raw, dict):
                from .software_diagnostics import validate_sources
                if set(raw) != {'items', 'sources'} or not isinstance(raw['items'], list):
                    raise ValueError('Invalid software envelope')
                self.source_diagnostics = validate_sources(raw['sources'])
                failed = next((s for s in self.source_diagnostics if s['status'] == 'collection_failed'), None)
                if failed:
                    raise CollectionError(failed['error'])
                if len(raw['items']) != sum(s['selected_entries'] for s in self.source_diagnostics):
                    raise ValueError('Invalid software source count')
                view_counts = {s['registry_view']: 0 for s in self.source_diagnostics}
                for row in raw['items']:
                    if not isinstance(row, dict) or row.get('registry_view') not in view_counts:
                        raise ValueError('Invalid software row view')
                    view_counts[row['registry_view']] += 1
                if any(view_counts[s['registry_view']] != s['selected_entries'] for s in self.source_diagnostics):
                    raise ValueError('Invalid software per-view count')
                raw = raw['items']
            observed_at = now()
            if query.list_type:
                # PowerShell may unwrap singleton/empty arrays; require explicit array output.
                limit = MAX_SERVICES if self.name == 'services' else MAX_ANTIVIRUS if self.name == 'antivirus' else MAX_ITEMS
                if not isinstance(raw, list) or len(raw) > limit:
                    raise ValueError('Invalid list')
                items = []
                for row in raw:
                    source = query.source
                    if self.name == 'software' and self.source_diagnostics is not None:
                        if not isinstance(row, dict) or set(row) != {'name', 'version', 'registry_view'} or row['registry_view'] not in {'Registry64', 'Registry32'}:
                            raise ValueError('Invalid software row provenance')
                        source = query.source + '/' + row['registry_view']
                        row = {key: value for key, value in row.items() if key != 'registry_view'}
                    if query.list_type is str:
                        item = field(row, query.source, observed_at, str)
                        if item.status == Status.OK and item.value not in {'DomainAuthenticated', 'Private', 'Public'}:
                            item = CollectedField(None, observed_at, query.source, Status.COLLECTION_FAILED, 'unexpected_output')
                        items.append(item)
                    else:
                        keys = {f.name for f in fields(query.list_type)}
                        if not isinstance(row, dict) or set(row) - keys:
                            raise ValueError('Invalid row')
                        values = {}
                        for key in keys:
                            try:
                                values[key] = field(row.get(key), source, observed_at, TYPES[key])
                                allowed = ({'state': SERVICE_STATES, 'startup_type': STARTUP_TYPES}.get(key)
                                           if self.name == 'services' else {'Domain', 'Private', 'Public'}
                                           if self.name == 'firewall' and key == 'name' else None)
                                if allowed is not None and values[key].status == Status.OK and values[key].value not in allowed:
                                    raise ValueError('Unexpected enum')
                            except ValueError:
                                values[key] = CollectedField(None, observed_at, source, Status.COLLECTION_FAILED, 'unexpected_output')
                        if self.name == 'disks' and all(values[k].status == Status.OK for k in ('total_bytes', 'free_bytes', 'used_bytes')):
                            if values['free_bytes'].value + values['used_bytes'].value != values['total_bytes'].value:
                                for key in ('total_bytes', 'free_bytes', 'used_bytes'):
                                    values[key] = CollectedField(None, observed_at, query.source, Status.COLLECTION_FAILED, 'unexpected_output')
                        items.append(query.list_type(**values))
                # Registry views and connection categories can repeat identical observations.
                # Coalesce exact normalized rows locally; the untrusted import validator rejects duplicates.
                if self.name in {'software', 'active_profiles', 'antivirus'}:
                    items = list(dict.fromkeys(items))
                else:
                    if len(items) != len(set(items)):
                        raise ValueError('Duplicate row')
                    identity_keys = ('name', 'description') if self.name == 'interfaces' else ('name',)
                    seen = set()
                    for item in items:
                        identity = tuple(getattr(item, key) for key in identity_keys)
                        if all(value.status == Status.OK for value in identity):
                            key = tuple(value.value.casefold() for value in identity)
                            if key in seen:
                                raise ValueError('Duplicate identity')
                            seen.add(key)
                result = {'status': field(len(items), query.source, observed_at, int), 'items': tuple(items)}
            else:
                if not isinstance(raw, dict) or set(raw) - set(query.fields):
                    raise ValueError('Invalid result')
                result = {}
                for key in query.fields:
                    try:
                        result[key] = field(raw.get(key), query.source, observed_at, TYPES[key])
                        if key in {'updates_last_install', 'defender_signature_updated', 'updates_last_search', 'updates_paused_until'} and result[key].status == Status.OK:
                            timestamp(result[key].value)
                        allowed = {'bitlocker_system_drive': BITLOCKER_STATES, 'uac_admin_prompt': UAC_PROMPT_LEVELS,
                                   'updates_service_start': SERVICE_START_TYPES,
                                   'firewall_domain_inbound': FIREWALL_ACTIONS, 'firewall_private_inbound': FIREWALL_ACTIONS,
                                   'firewall_public_inbound': FIREWALL_ACTIONS}.get(key)
                        if allowed is not None and result[key].status == Status.OK and result[key].value not in allowed:
                            raise ValueError('Unexpected enumerated value')
                        if key == 'updates_service_state' and result[key].status == Status.OK and result[key].value not in UPDATE_STATES:
                            raise ValueError('Unexpected service state')
                    except ValueError:
                        result[key] = CollectedField(None, observed_at, query.source, Status.COLLECTION_FAILED, 'unexpected_output')
            collection_status(self.name, 'completed')
            return result
        except CollectionError as exc:
            status, code = exc.status, exc.code
        except subprocess.TimeoutExpired:
            status, code = Status.COLLECTION_FAILED, 'timeout'
        except PermissionError:
            status, code = Status.COLLECTION_FAILED, 'permission_denied'
        except FileNotFoundError:
            status, code = Status.NOT_AVAILABLE, 'source_unavailable'
        except OSError:
            status, code = Status.COLLECTION_FAILED, 'windows_api_failed'
        except (ValueError, TypeError):
            status, code = Status.COLLECTION_FAILED, 'unexpected_output'
        collection_status(self.name, status.value)
        return self.unavailable(status, code)
