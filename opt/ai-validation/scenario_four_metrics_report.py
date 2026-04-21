#!/opt/ai-analysis-service/.venv/bin/python
"""Run four-metric evaluation for additional security datasets.

Scenarios:
- LSASS_campaign_01 (logonpasswords)
- LSASS_campaign_05 (host json + zeek + pcap)
- APT29 day1 (eval host logs + zeek)
- GoldenSAMLADFSMailAccess (AAD + Defender + Office + Windows)
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import tempfile
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import sys
sys.path.insert(0, '/opt/ai-analysis-service')
import wazuh_attack_chain_analyzer as analyzer

UNKNOWN = 'unknown'

SCENARIOS: Dict[str, Dict[str, Any]] = {
    'lsass_campaign_01': {
        'title': 'LSASS Campaign 01 (LogonPasswords)',
        'sources': [
            Path('/opt/Security-Datasets/datasets/compound/LSASS_campaign_01/metasploit_logonpasswords_lsass_memory_dump.zip'),
            Path('/opt/Security-Datasets/datasets/compound/LSASS_campaign_01/metasploit_logonpasswords_lsass_memory_dump_zeek_logs.zip'),
        ],
        'pcap': Path('/opt/Security-Datasets/datasets/compound/LSASS_campaign_01/metasploit_logonpasswords_lsass_memory_dump_pcapng.zip'),
        'expected_actions': ['block_ip', 'isolate_host', 'quarantine_file', 'kill_process'],
        'expected_ai_classifications': ['credential_access', 'command_execution', 'malware'],
        'expected_ai_response_categories': ['Credential_Access', 'Command_Execution', 'Suspicious_Exec', 'Malware', 'Privilege_Escalation'],
    },
    'lsass_campaign_05': {
        'title': 'LSASS Campaign 05 (SharpDump)',
        'sources': [
            Path('/opt/Security-Datasets/datasets/compound/LSASS_campaign_05/metasploit_sharpdump_lsass_memory_dump.zip'),
            Path('/opt/Security-Datasets/datasets/compound/LSASS_campaign_05/metasploit_sharpdump_lsass_memory_dump_zeek_logs.zip'),
        ],
        'pcap': Path('/opt/Security-Datasets/datasets/compound/LSASS_campaign_05/metasploit_sharpdump_lsass_memory_dump_pcapng.zip'),
        'expected_actions': ['block_ip', 'isolate_host', 'quarantine_file', 'kill_process'],
        'expected_ai_classifications': ['credential_access', 'command_execution', 'malware'],
        'expected_ai_response_categories': ['Credential_Access', 'Command_Execution', 'Suspicious_Exec', 'Malware', 'Privilege_Escalation'],
    },
    'apt29_day1': {
        'title': 'APT29 Day1',
        'sources': [
            Path('/opt/Security-Datasets/datasets/compound/apt29/day1/apt29_evals_day1_manual.zip'),
            Path('/opt/Security-Datasets/datasets/compound/apt29/day1/zeek/NASHUA-zeek_logs.zip'),
            Path('/opt/Security-Datasets/datasets/compound/apt29/day1/zeek/SCRANTON-zeek_logs.zip'),
        ],
        'pcap': None,
        'expected_actions': ['block_ip', 'isolate_host', 'kill_process'],
        'expected_ai_classifications': ['command_execution', 'credential_access', 'discovery', 'collection', 'malware'],
        'expected_ai_response_categories': ['Command_Execution', 'Credential_Access', 'Discovery', 'Collection', 'Malware', 'Suspicious_Exec', 'Privilege_Escalation'],
    },
    'golden_saml_adfs_mail_access': {
        'title': 'GoldenSAML ADFS Mail Access',
        'sources': [
            Path('/opt/Security-Datasets/datasets/compound/GoldenSAMLADFSMailAccess/AADAuditEvents.Zip'),
            Path('/opt/Security-Datasets/datasets/compound/GoldenSAMLADFSMailAccess/Microsoft365DefenderEvents.Zip'),
            Path('/opt/Security-Datasets/datasets/compound/GoldenSAMLADFSMailAccess/OfficeActivityEvents.Zip'),
            Path('/opt/Security-Datasets/datasets/compound/GoldenSAMLADFSMailAccess/WindowsEvents.Zip'),
        ],
        'pcap': None,
        'expected_actions': ['block_ip', 'isolate_host'],
        'expected_ai_classifications': ['credential_access', 'collection', 'discovery', 'command_execution'],
        'expected_ai_response_categories': ['Credential_Access', 'Collection', 'Discovery', 'Command_Execution', 'Suspicious_Exec'],
    },
}


def _is_lsass_scenario(scenario: str) -> bool:
    return str(scenario or '').startswith('lsass_campaign_')


def _is_apt29_scenario(scenario: str) -> bool:
    return str(scenario or '').startswith('apt29_')


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _coalesce(*values: Any, default: str = UNKNOWN) -> str:
    for value in values:
        if value not in (None, '', '-', 'null'):
            return str(value)
    return default


def _lower(value: Any) -> str:
    return str(value or '').lower()


def _normalize_label(value: Any) -> str:
    return _lower(value).strip().replace('-', '_').replace(' ', '_')


def _clean_text(value: Any, max_len: int = 260) -> str:
    text = ''.join(ch if 32 <= ord(ch) < 127 else ' ' for ch in str(value or ''))
    text = re.sub(r'\s+', ' ', text).strip()
    return text[:max_len]


def _load_json_lines_from_zip(path: Path) -> List[Dict[str, Any]]:
    with zipfile.ZipFile(path, 'r') as zf:
        member = zf.namelist()[0]
        text = zf.read(member).decode('utf-8', 'ignore')

    rows: List[Dict[str, Any]] = []
    stripped = text.strip()
    if stripped.startswith('['):
        try:
            arr = json.loads(stripped)
            if isinstance(arr, list):
                return [x for x in arr if isinstance(x, dict)]
        except json.JSONDecodeError:
            pass

    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return rows


def _extract_message_field(message: str, key: str) -> str:
    pattern = re.compile(
        rf'{re.escape(key)}:\s*(.+?)(?:\s{{2,}}[A-Za-z][A-Za-z0-9_ ]*:\s|$)',
        re.IGNORECASE,
    )
    match = pattern.search(message)
    if match:
        return match.group(1).strip()
    return UNKNOWN


def _event_action_from_event_id(event_id: str) -> str:
    mapping = {
        '1': 'process create',
        '3': 'network connect',
        '7': 'module load',
        '10': 'process access',
        '11': 'file create',
        '12': 'registry create',
        '13': 'registry set',
        '18': 'pipe connect',
        '22': 'dns query',
        '29': 'file executable detect',
        '4104': 'powershell script block',
        '4624': 'logon success',
        '4662': 'object operation',
        '5379': 'credential manager read',
    }
    return mapping.get(str(event_id), 'event')


def _rule_level_for_blob(blob: str, base: int = 4) -> int:
    text = blob.lower()
    if any(k in text for k in ['sharpdump', 'lsass.exe', 'credential', 'dump', 'minidump']):
        base = max(base, 10)
    if any(k in text for k in ['mailitemsaccessed', 'certificates and secrets', 'delegated permission grant', 'directory services replication']):
        base = max(base, 10)
    if any(k in text for k in ['ldapsearch', 'ad fs', 'token', 'saml']):
        base = max(base, 8)
    if any(k in text for k in ['psexec', 'wmic', 'dce_rpc', 'smb', 'kerberos', 'rubeus', 'adfind', 'lateral movement']):
        base = max(base, 9)
    if any(k in text for k in ['process create', 'powershell', 'network connect']):
        base = max(base, 7)
    return base


def _prepare_row(row: Dict[str, Any]) -> Dict[str, Any]:
    return analyzer.prepare_event_record(row)


def _normalize_lsass_host_json(path: Path) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    rows = _load_json_lines_from_zip(path)
    out: List[Dict[str, Any]] = []

    for item in rows:
        message = str(item.get('Message') or '')
        event_id = str(item.get('EventID') or '0')

        process = _coalesce(
            item.get('ProcessName'),
            _extract_message_field(message, 'Image'),
            _extract_message_field(message, 'SourceImage'),
        )
        command = _coalesce(
            _extract_message_field(message, 'CommandLine'),
            item.get('CommandLine'),
            item.get('OperationName'),
            message[:220],
        )
        file_path = _coalesce(
            _extract_message_field(message, 'TargetFilename'),
            _extract_message_field(message, 'ImageLoaded'),
            item.get('FolderPath'),
        )
        src_ip = _coalesce(
            _extract_message_field(message, 'SourceIp'),
            item.get('IpAddress'),
        )
        dst_ip = _coalesce(
            _extract_message_field(message, 'DestinationIp'),
            item.get('DestinationIp'),
        )
        user = _coalesce(
            _extract_message_field(message, 'User'),
            _extract_message_field(message, 'SourceUser'),
            item.get('AccountName'),
        )

        blob = ' '.join([
            str(item.get('SourceName') or ''),
            str(item.get('Channel') or ''),
            message,
            command,
            process,
            file_path,
        ])
        rule_level = _rule_level_for_blob(blob)

        row = {
            'timestamp': analyzer.to_naive_dt(_coalesce(item.get('@timestamp'), item.get('TimeCreated'))),
            'agent_id': 'lsass-c05',
            'agent_name': _coalesce(item.get('Hostname'), item.get('Computer')),
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'user': user,
            'command': command,
            'process': process,
            'file_path': file_path,
            'event_action': _event_action_from_event_id(event_id),
            'rule_id': f"host-{_coalesce(item.get('SourceName')).lower().replace(' ','_')}-{event_id}",
            'rule_level': rule_level,
            'rule_description': _coalesce(item.get('SourceName'), default='Windows event'),
            'rule_groups': ['windows', 'host', _coalesce(item.get('SourceName')).lower().replace(' ', '_')],
            'decoder': _coalesce(item.get('SourceName')).lower().replace(' ', '_'),
            'location': _coalesce(item.get('Channel'), default='windows-event'),
        }
        out.append(_prepare_row(row))

    return out, {
        'source_zip': str(path),
        'raw_record_count': len(rows),
        'normalized_record_count': len(out),
    }


def _parse_zeek_table(text: str) -> Tuple[List[str], List[List[str]]]:
    fields: List[str] = []
    rows: List[List[str]] = []
    for line in text.splitlines():
        line = line.strip('\n')
        if not line:
            continue
        if line.startswith('#fields'):
            fields = line.split('\t')[1:]
            continue
        if line.startswith('#'):
            continue
        rows.append(line.split('\t'))
    return fields, rows


def _normalize_lsass_zeek(path: Path) -> Tuple[List[Dict[str, Any]], Dict[str, Any], Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    counters: Dict[str, int] = {}
    evidence: Dict[str, Any] = {
        'http_executable_download': False,
        'suspicious_http_hosts': [],
        'top_network_peers': [],
    }

    with zipfile.ZipFile(path, 'r') as zf:
        members = [m for m in zf.namelist() if m.endswith('.log')]
        for member in members:
            text = zf.read(member).decode('utf-8', 'ignore')
            fields, rows = _parse_zeek_table(text)
            counters[member] = len(rows)

            if member == 'conn.log' and fields:
                idx = {name: i for i, name in enumerate(fields)}
                for arr in rows:
                    if len(arr) < len(fields):
                        continue
                    ts = arr[idx['ts']]
                    src = arr[idx['id.orig_h']]
                    dst = arr[idx['id.resp_h']]
                    proto = arr[idx['proto']]
                    service = arr[idx['service']]
                    row = {
                        'timestamp': analyzer.to_naive_dt(datetime.fromtimestamp(float(ts), timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')),
                        'agent_id': 'lsass-c05-zeek',
                        'agent_name': 'zeek',
                        'src_ip': _coalesce(src),
                        'dst_ip': _coalesce(dst),
                        'user': UNKNOWN,
                        'command': f'{proto} {service}',
                        'process': 'network',
                        'file_path': UNKNOWN,
                        'event_action': 'network connect',
                        'rule_id': 'zeek-conn',
                        'rule_level': 5,
                        'rule_description': 'Zeek conn event',
                        'rule_groups': ['network', 'zeek', 'conn'],
                        'decoder': 'zeek-conn',
                        'location': 'zeek',
                    }
                    records.append(_prepare_row(row))

            if member == 'http.log' and fields:
                idx = {name: i for i, name in enumerate(fields)}
                for arr in rows:
                    if len(arr) < len(fields):
                        continue
                    ts = arr[idx['ts']]
                    src = arr[idx['id.orig_h']]
                    dst = arr[idx['id.resp_h']]
                    method = arr[idx['method']]
                    host = arr[idx['host']]
                    uri = arr[idx['uri']]
                    mime = arr[idx.get('resp_mime_types', 0)] if 'resp_mime_types' in idx else '-'
                    blob = ' '.join([method, host, uri, mime]).lower()
                    rule_level = 6
                    if 'application/x-dosexec' in blob:
                        rule_level = 11
                        evidence['http_executable_download'] = True
                        if host not in evidence['suspicious_http_hosts'] and host not in ('-', '(empty)', ''):
                            evidence['suspicious_http_hosts'].append(host)
                    row = {
                        'timestamp': analyzer.to_naive_dt(datetime.fromtimestamp(float(ts), timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')),
                        'agent_id': 'lsass-c05-zeek',
                        'agent_name': 'zeek',
                        'src_ip': _coalesce(src),
                        'dst_ip': _coalesce(dst),
                        'user': UNKNOWN,
                        'command': f'{method} {host}{uri}',
                        'process': 'http',
                        'file_path': mime,
                        'event_action': 'http request',
                        'rule_id': 'zeek-http',
                        'rule_level': rule_level,
                        'rule_description': 'Zeek http event',
                        'rule_groups': ['network', 'zeek', 'http'],
                        'decoder': 'zeek-http',
                        'location': 'zeek',
                    }
                    records.append(_prepare_row(row))

    peer_count: Dict[str, int] = {}
    for r in records:
        ip = str(r.get('dst_ip') or UNKNOWN)
        if ip == UNKNOWN:
            continue
        peer_count[ip] = peer_count.get(ip, 0) + 1
    evidence['top_network_peers'] = sorted(peer_count.items(), key=lambda x: x[1], reverse=True)[:10]

    total_rows = sum(counters.values())
    return records, {
        'source_zip': str(path),
        'raw_record_count': total_rows,
        'normalized_record_count': len(records),
        'member_rows': counters,
    }, evidence


def _normalize_apt29_eval(path: Path) -> Tuple[List[Dict[str, Any]], Dict[str, Any], Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    evidence: Dict[str, Any] = {
        'apt_powershell_exec': 0,
        'apt_wmi_remote': 0,
        'apt_credential_access': 0,
        'apt_lateral_smb_rpc': 0,
        'apt_c2_transfer': 0,
        'apt_persistence_changes': 0,
    }
    raw_count = 0
    filtered_count = 0

    marker_re = re.compile(
        r'powershell|wmic|wmi|psexec|paexec|winrm|dce_rpc|smb|kerberos|rubeus|'
        r'mimikatz|sekurlsa|lsass|adfind|rundll32|regsvr32|certutil|bitsadmin|'
        r'invoke-webrequest|downloadstring|schtasks|service|logonpasswords|dump',
        re.IGNORECASE,
    )
    interesting_sources = {
        'microsoft-windows-powershell',
        'powershell',
        'microsoft-windows-wmi-activity',
        'microsoft-windows-sysmon',
        'microsoft-windows-security-auditing',
    }
    always_event_ids = {
        '1', '3', '10', '11', '12', '13',
        '800', '4103', '4104',
        '4624', '4625', '4648', '4662', '4688',
        '4697', '4698', '4703', '4719',
        '5140', '5145', '5156', '5158',
    }

    with zipfile.ZipFile(path, 'r') as zf:
        member = zf.namelist()[0]
        with zf.open(member, 'r') as f:
            for raw in f:
                try:
                    item = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if not isinstance(item, dict):
                    continue
                raw_count += 1

                message = str(item.get('Message') or '')
                source_name = _lower(item.get('SourceName'))
                event_id = str(item.get('EventID') or '')
                blob = ' '.join([
                    _lower(message),
                    _lower(item.get('SourceImage')),
                    _lower(item.get('TargetImage')),
                    _lower(item.get('CommandLine')),
                    _lower(item.get('ProcessName')),
                    _lower(item.get('host')),
                    _lower(item.get('Task')),
                ])
                keep = (
                    bool(marker_re.search(blob))
                    or source_name in interesting_sources
                    or event_id in always_event_ids
                )
                if not keep:
                    continue
                filtered_count += 1

                if 'powershell' in blob:
                    evidence['apt_powershell_exec'] += 1
                if 'wmic' in blob or 'wmi' in blob:
                    evidence['apt_wmi_remote'] += 1
                if any(x in blob for x in ['lsass', 'mimikatz', 'sekurlsa', 'rubeus', 'kerberos']):
                    evidence['apt_credential_access'] += 1
                if any(x in blob for x in ['psexec', 'paexec', 'smb', 'dce_rpc', 'winrm']):
                    evidence['apt_lateral_smb_rpc'] += 1
                if any(x in blob for x in ['http://', 'https://', 'bitsadmin', 'invoke-webrequest', 'downloadstring', 'certutil']):
                    evidence['apt_c2_transfer'] += 1
                if any(x in blob for x in ['schtasks', 'run key', 'startup', 'service create', 'registry']):
                    evidence['apt_persistence_changes'] += 1

                process = _coalesce(
                    item.get('ProcessName'),
                    item.get('SourceImage'),
                    _extract_message_field(message, 'Image'),
                    _extract_message_field(message, 'SourceImage'),
                )
                command = _coalesce(
                    item.get('CommandLine'),
                    _extract_message_field(message, 'CommandLine'),
                    message[:220],
                )
                file_path = _coalesce(
                    item.get('TargetFilename'),
                    item.get('TargetObject'),
                    item.get('FileName'),
                    _extract_message_field(message, 'TargetFilename'),
                    _extract_message_field(message, 'ImageLoaded'),
                )
                src_ip = _coalesce(
                    item.get('SourceIp'),
                    item.get('IpAddress'),
                    item.get('SourceAddress'),
                    _extract_message_field(message, 'SourceIp'),
                )
                dst_ip = _coalesce(
                    item.get('DestinationIp'),
                    item.get('DestinationIPAddress'),
                    item.get('DestAddress'),
                    _extract_message_field(message, 'DestinationIp'),
                )
                user = _coalesce(
                    item.get('User'),
                    item.get('AccountName'),
                    item.get('SubjectUserName'),
                    _extract_message_field(message, 'User'),
                    _extract_message_field(message, 'SourceUser'),
                )
                timestamp = _coalesce(
                    item.get('@timestamp'),
                    item.get('EventTime'),
                    item.get('TimeCreated'),
                    item.get('EventReceivedTime'),
                )
                row = {
                    'timestamp': analyzer.to_naive_dt(timestamp),
                    'agent_id': 'apt29-day1',
                    'agent_name': _coalesce(item.get('host'), item.get('Hostname'), item.get('Computer')),
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'user': user,
                    'command': command,
                    'process': process,
                    'file_path': file_path,
                    'event_action': _event_action_from_event_id(event_id),
                    'rule_id': f'apt29-{source_name.replace(" ", "_")}-{event_id}',
                    'rule_level': _rule_level_for_blob(blob),
                    'rule_description': _coalesce(item.get('SourceName'), default='APT29 event'),
                    'rule_groups': ['windows', 'apt29', source_name.replace(' ', '_') if source_name else 'event'],
                    'decoder': source_name.replace(' ', '_') if source_name else 'apt29',
                    'location': _coalesce(item.get('Channel'), default='windows-event'),
                }
                records.append(_prepare_row(row))

    return records, {
        'source_zip': str(path),
        'raw_record_count': raw_count,
        'normalized_record_count': len(records),
        'filtered_record_count': filtered_count,
    }, evidence


def _normalize_apt29_zeek_json(path: Path) -> Tuple[List[Dict[str, Any]], Dict[str, Any], Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    member_rows: Dict[str, int] = {}
    evidence: Dict[str, Any] = {
        'zeek_lateral_signals': 0,
        'zeek_kerberos_signals': 0,
        'zeek_http_transfer_signals': 0,
    }

    with zipfile.ZipFile(path, 'r') as zf:
        members = [m for m in zf.namelist() if m.endswith('.log')]
        for member in members:
            cnt = 0
            with zf.open(member, 'r') as f:
                for raw in f:
                    try:
                        obj = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    cnt += 1

                    stream = _coalesce(obj.get('@stream'), default=Path(member).stem)
                    ts = obj.get('ts')
                    if isinstance(ts, (int, float)):
                        ts_str = datetime.fromtimestamp(float(ts), timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
                    else:
                        ts_str = _coalesce(ts, datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))

                    src_ip = _coalesce(obj.get('id_orig_h'))
                    dst_ip = _coalesce(obj.get('id_resp_h'))
                    service = _coalesce(obj.get('service'))
                    method = _coalesce(obj.get('method'))
                    host = _coalesce(obj.get('host'))
                    uri = _coalesce(obj.get('uri'))
                    query = _coalesce(obj.get('query'))
                    filename = _coalesce(obj.get('filename'))
                    mime = _coalesce(obj.get('mime_type'), obj.get('resp_mime_types'))

                    event_action = {
                        'conn': 'network connect',
                        'dns': 'dns query',
                        'http': 'http request',
                        'files': 'file transfer',
                        'smb_files': 'smb file transfer',
                        'dce_rpc': 'rpc call',
                        'kerberos': 'kerberos auth',
                    }.get(stream, 'network telemetry')

                    command = _coalesce(
                        f'{stream} {service} {method} {host}{uri}',
                        f'{stream} {service}',
                        default=f'{stream} event',
                    )
                    file_path = _coalesce(uri, filename, query, mime)
                    blob = ' '.join([
                        _lower(stream),
                        _lower(service),
                        _lower(command),
                        _lower(file_path),
                        _lower(mime),
                    ])

                    if any(x in blob for x in ['smb', 'dce_rpc', 'psexec', 'winrm']):
                        evidence['zeek_lateral_signals'] += 1
                    if 'kerberos' in blob:
                        evidence['zeek_kerberos_signals'] += 1
                    if stream == 'http' and any(x in blob for x in ['application/x-dosexec', '.exe', '.dll', 'download']):
                        evidence['zeek_http_transfer_signals'] += 1

                    row = {
                        'timestamp': analyzer.to_naive_dt(ts_str),
                        'agent_id': 'apt29-day1-zeek',
                        'agent_name': _coalesce(obj.get('@system'), default='zeek'),
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'user': UNKNOWN,
                        'command': command,
                        'process': 'network',
                        'file_path': file_path,
                        'event_action': event_action,
                        'rule_id': f'apt29-zeek-{stream}',
                        'rule_level': _rule_level_for_blob(blob, base=5),
                        'rule_description': f'Zeek {stream} event',
                        'rule_groups': ['network', 'zeek', 'apt29', stream],
                        'decoder': f'zeek-{stream}',
                        'location': 'zeek',
                    }
                    records.append(_prepare_row(row))

            member_rows[member] = cnt

    return records, {
        'source_zip': str(path),
        'raw_record_count': sum(member_rows.values()),
        'normalized_record_count': len(records),
        'member_rows': member_rows,
    }, evidence


def _normalize_golden_source(path: Path) -> Tuple[List[Dict[str, Any]], Dict[str, Any], Dict[str, Any]]:
    rows = _load_json_lines_from_zip(path)
    out: List[Dict[str, Any]] = []
    evidence: Dict[str, Any] = {
        'aad_cert_secret_update': 0,
        'ldap_search_events': 0,
        'mail_access_events': 0,
        'delegated_permission_grants': 0,
        'adfs_events': 0,
    }

    name = path.name.lower()
    for item in rows:
        op = _coalesce(item.get('OperationName'), item.get('ActionType'), item.get('Operation'), item.get('Activity'))
        process = _coalesce(
            item.get('InitiatingProcessFileName'),
            item.get('ProcessName'),
            item.get('EventSourceName'),
            item.get('SourceSystem'),
        )
        command = _coalesce(
            item.get('InitiatingProcessCommandLine'),
            item.get('UserAgent'),
            op,
        )
        file_path = _coalesce(item.get('FolderPath'), item.get('ObjectName'), item.get('targetDisplayName'))
        user = _coalesce(item.get('UserId'), item.get('InitiatingUserOrApp'), item.get('AccountName'), item.get('ClaimsName'))
        src_ip = _coalesce(item.get('Client_IPAddress'), item.get('IPAddress'), item.get('SourceAddress'))
        dst_ip = _coalesce(item.get('DestinationIPAddress'), item.get('RemoteIP'), item.get('DestAddress'))

        timestamp = _coalesce(item.get('TimeGenerated'), item.get('Timestamp'), item.get('ActivityDateTime'))

        blob = ' '.join(str(v) for v in item.values()).lower()
        if 'certificates and secrets management' in blob or 'keydescription' in blob:
            evidence['aad_cert_secret_update'] += 1
        if 'ldapsearch' in blob or 'ldapsearch' in _lower(op):
            evidence['ldap_search_events'] += 1
        if 'mailitemsaccessed' in blob:
            evidence['mail_access_events'] += 1
        if 'delegated permission grant' in blob or 'directory services replication' in blob:
            evidence['delegated_permission_grants'] += 1
        if 'ad fs' in blob or 'adfs' in blob:
            evidence['adfs_events'] += 1

        groups = ['cloud', 'identity']
        if 'office' in name:
            groups.append('office365')
        if 'defender' in name:
            groups.append('m365_defender')
        if 'aad' in name:
            groups.append('azure_ad')
        if 'windows' in name:
            groups.append('windows_audit')

        row = {
            'timestamp': analyzer.to_naive_dt(timestamp),
            'agent_id': 'golden-saml',
            'agent_name': _coalesce(item.get('Computer'), item.get('DeviceName'), default='cloud-audit'),
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'user': user,
            'command': command,
            'process': process,
            'file_path': file_path,
            'event_action': _coalesce(item.get('ActionType'), item.get('Operation'), item.get('OperationName'), default='identity-event'),
            'rule_id': f'golden-{_coalesce(item.get("Type"), default="event").lower()}-{_coalesce(item.get("EventID"), item.get("ActionType"), default="x")}',
            'rule_level': _rule_level_for_blob(blob, base=5),
            'rule_description': op,
            'rule_groups': groups,
            'decoder': _coalesce(item.get('Type'), default='identity-audit').lower(),
            'location': _coalesce(item.get('Channel'), item.get('SourceSystem'), default='cloud'),
        }
        out.append(_prepare_row(row))

    return out, {
        'source_zip': str(path),
        'raw_record_count': len(rows),
        'normalized_record_count': len(out),
    }, evidence


def _extract_pcap_evidence(zip_path: Optional[Path], use_tcpdump: bool = True) -> Dict[str, Any]:
    if not zip_path:
        return {
            'available': False,
            'contains_network_control_channel': False,
            'suspicious_peers': [],
            'protocol_hints': [],
        }

    with zipfile.ZipFile(zip_path, 'r') as zf:
        member = zf.namelist()[0]
        payload = zf.read(member)

    evidence = {
        'available': True,
        'pcap_zip': str(zip_path),
        'pcap_member': member,
        'parser': 'raw-only',
        'contains_network_control_channel': False,
        'suspicious_peers': [],
        'protocol_hints': [],
    }

    raw_text = payload.decode('latin1', 'ignore').lower()
    protocol_hints = []
    for token in ['smb', 'dcerpc', 'kerberos', 'ldap', 'http', 'dns', 'msrpc']:
        if token in raw_text:
            protocol_hints.append(token)
    evidence['protocol_hints'] = protocol_hints

    if use_tcpdump:
        with tempfile.TemporaryDirectory() as tmp:
            pcap_path = Path(tmp) / member
            pcap_path.write_bytes(payload)
            run = subprocess.run(
                ['tcpdump', '-nn', '-r', str(pcap_path)],
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            text = (run.stdout or '') + '\n' + (run.stderr or '')
            evidence['parser'] = 'tcpdump+raw'
            flows = re.findall(r'IP\s+([0-9a-fA-F:\.]+)\.(\d+)\s*>\s*([0-9a-fA-F:\.]+)\.(\d+):', text)
            peers: Dict[str, int] = {}
            for src, _sp, dst, _dp in flows:
                peers[dst] = peers.get(dst, 0) + 1
                peers[src] = peers.get(src, 0) + 1
            evidence['suspicious_peers'] = sorted(peers.items(), key=lambda x: x[1], reverse=True)[:10]
            evidence['contains_network_control_channel'] = bool(evidence['suspicious_peers'])

    return evidence


def _select_attack_slice(scenario: str, records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []

    if _is_lsass_scenario(scenario):
        markers = [
            'lsass',
            'credential',
            'dump',
            'minidump',
            'application/x-dosexec',
            'mimikatz',
            'sekurlsa',
            'procdump',
            'nanodump',
            'dumpert',
            'comsvcs',
            'rundll32',
        ]
    elif _is_apt29_scenario(scenario):
        markers = [
            'powershell',
            'wmic',
            'psexec',
            'winrm',
            'smb',
            'dce_rpc',
            'kerberos',
            'lsass',
            'mimikatz',
            'sekurlsa',
            'rubeus',
            'adfind',
            'downloadstring',
            'invoke-webrequest',
            'bitsadmin',
            'certutil',
            'schtasks',
            'service create',
            'registry',
        ]
    else:
        markers = ['certificates and secrets', 'keydescription', 'ldapsearch', 'mailitemsaccessed', 'delegated permission grant', 'ad fs', 'adfs', 'directory services replication']

    for r in records:
        blob = ' '.join([
            _lower(r.get('command')),
            _lower(r.get('process')),
            _lower(r.get('file_path')),
            _lower(r.get('rule_description')),
            _lower(r.get('event_action')),
            ' '.join(_lower(x) for x in (r.get('rule_groups') or [])),
        ])
        score = int(r.get('rule_level') or 0)
        if any(m in blob for m in markers) or score >= 10:
            out.append(r)

    out.sort(key=lambda item: item['timestamp'])
    return out


def _to_timeline(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    timeline: List[Dict[str, Any]] = []
    for r in records:
        timeline.append({
            'timestamp': r['timestamp'].isoformat(),
            'agent_id': r['agent_id'],
            'agent_name': r['agent_name'],
            'src_ip': r['src_ip'],
            'dst_ip': r['dst_ip'],
            'user': r['user'],
            'command': r['command'],
            'process': r['process'],
            'file_path': r['file_path'],
            'event_action': r['event_action'],
            'rule_id': r['rule_id'],
            'rule_level': int(r['rule_level']),
            'rule_description': r['rule_description'],
            'decoder': r['decoder'],
            'location': r['location'],
            'attack_stage': r['attack_stage'],
            'stage_confidence': r['stage_confidence'],
            'stage_reason': r['stage_reason'],
            'attack_stage_candidates': r['attack_stage_candidates'],
            'stage_score_map': r['stage_score_map'],
            'stage_reasons': r['stage_reasons'],
            'mitre_tactics': r['mitre_tactics'],
            'mitre_techniques': r['mitre_techniques'],
            'mitre_technique_ids': r['mitre_technique_ids'],
            'mitre_reason': r['mitre_reason'],
        })
    return timeline


def _extract_observations(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        'command_samples': [str(r.get('command')) for r in records if r.get('command') not in (None, '', UNKNOWN)][:10],
        'processes': sorted({str(r.get('process')) for r in records if r.get('process') not in (None, '', UNKNOWN)}),
        'files': sorted({str(r.get('file_path')) for r in records if r.get('file_path') not in (None, '', UNKNOWN)}),
        'src_ips': sorted({str(r.get('src_ip')) for r in records if r.get('src_ip') not in (None, '', UNKNOWN)}),
        'destination_ips': sorted({str(r.get('dst_ip')) for r in records if r.get('dst_ip') not in (None, '', UNKNOWN)}),
    }


def _sample_records_uniform(records: List[Dict[str, Any]], max_events: int = 40) -> List[Dict[str, Any]]:
    if max_events <= 0 or len(records) <= max_events:
        return records
    if max_events == 1:
        return [records[-1]]
    step = (len(records) - 1) / float(max_events - 1)
    out: List[Dict[str, Any]] = []
    for i in range(max_events):
        idx = int(round(i * step))
        if idx < 0:
            idx = 0
        if idx >= len(records):
            idx = len(records) - 1
        out.append(records[idx])
    return out


def _build_ai_payload(scenario: str, records: List[Dict[str, Any]]) -> Dict[str, Any]:
    sampled = _sample_records_uniform(records, max_events=40)
    events: List[Dict[str, Any]] = []
    for i, r in enumerate(sampled):
        ts = r.get('timestamp')
        if hasattr(ts, 'strftime'):
            ts_str = ts.strftime('%Y-%m-%dT%H:%M:%SZ')
        else:
            ts_str = _coalesce(ts)

        full_log = _clean_text(' | '.join([
            str(r.get('rule_description') or ''),
            str(r.get('event_action') or ''),
            str(r.get('command') or ''),
            str(r.get('process') or ''),
            str(r.get('file_path') or ''),
            ' '.join(str(x) for x in (r.get('mitre_technique_ids') or [])),
        ]), max_len=1200)

        src_ip = str(r.get('src_ip') or '')
        events.append({
            'timestamp': ts_str,
            'agent': {
                'id': str(r.get('agent_id') or scenario),
                'name': str(r.get('agent_name') or scenario),
                'ip': '' if src_ip in ('', UNKNOWN) else src_ip,
            },
            'manager': {'name': 'ai-validation'},
            'id': f"{r.get('rule_id') or 'evt'}-{i}",
            'full_log': full_log,
            'location': str(r.get('location') or ''),
            'decoder': {'name': str(r.get('decoder') or 'custom')},
            'data': {
                'event_action': str(r.get('event_action') or ''),
                'command': str(r.get('command') or ''),
                'process': str(r.get('process') or ''),
                'file_path': str(r.get('file_path') or ''),
                'src_ip': '' if src_ip in ('', UNKNOWN) else src_ip,
                'dst_ip': '' if str(r.get('dst_ip') or '') in ('', UNKNOWN) else str(r.get('dst_ip')),
                'user': '' if str(r.get('user') or '') in ('', UNKNOWN) else str(r.get('user')),
                'rule_level': int(r.get('rule_level') or 0),
                'attack_stage': str(r.get('attack_stage') or ''),
                'mitre_technique_ids': r.get('mitre_technique_ids') or [],
            },
        })

    return {
        'generated_at': _now_iso(),
        'events': events,
        'assets': {
            'dataset': 'scenario-four-metrics',
            'scenario': scenario,
        },
    }


def _post_ai_analyze(api_url: str, payload: Dict[str, Any], timeout: int = 180) -> Dict[str, Any]:
    body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
    req = urllib.request.Request(
        api_url,
        data=body,
        headers={'Content-Type': 'application/json'},
        method='POST',
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read().decode('utf-8', 'ignore')
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode('utf-8', 'ignore')
        raise RuntimeError(f'HTTP {exc.code}: {detail[:300]}') from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f'URL error: {exc.reason}') from exc

    try:
        obj = json.loads(data)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f'invalid json: {data[:300]}') from exc
    if not isinstance(obj, dict):
        raise RuntimeError('invalid response payload type')
    return obj


def _build_metric5_ai_understanding(
    scenario: str,
    records: List[Dict[str, Any]],
    expected_classifications: List[str],
    expected_response_categories: List[str],
    ai_api_url: str,
    ai_timeout: int,
) -> Dict[str, Any]:
    if not records:
        return {
            'name': 'AI事件理解准确率',
            'formula': '(分类命中 + 响应类别命中) / 有效项数',
            'status': 'skipped',
            'reason': 'attack_slice 为空，无法构造 AI 输入。',
            'ai_understanding_accuracy': None,
            'classification_match': None,
            'response_category_match': None,
            'execution_note': 'N/A',
        }

    payload = _build_ai_payload(scenario, records)
    expected_cls_set = {_normalize_label(x) for x in (expected_classifications or [])}
    expected_cat_set = {_normalize_label(x) for x in (expected_response_categories or [])}

    try:
        result = _post_ai_analyze(ai_api_url, payload, timeout=ai_timeout)
    except Exception as exc:
        return {
            'name': 'AI事件理解准确率',
            'formula': '(分类命中 + 响应类别命中) / 有效项数',
            'status': 'error',
            'reason': f'AI服务调用失败: {exc}',
            'ai_understanding_accuracy': None,
            'classification_match': None,
            'response_category_match': None,
            'expected_classifications': sorted(expected_cls_set),
            'expected_response_categories': sorted(expected_cat_set),
            'execution_note': 'N/A',
        }

    classification = str(result.get('classification') or 'unknown')
    response_category = str(result.get('response_category') or 'Unknown')
    cls_match = _normalize_label(classification) in expected_cls_set if expected_cls_set else None
    cat_match = _normalize_label(response_category) in expected_cat_set if expected_cat_set else None

    values = [x for x in [cls_match, cat_match] if x is not None]
    score = (sum(1 for x in values if x) / len(values)) if values else None

    return {
        'name': 'AI事件理解准确率',
        'formula': '(分类命中 + 响应类别命中) / 有效项数',
        'status': 'ok',
        'classification': classification,
        'response_category': response_category,
        'severity': result.get('severity'),
        'summary': result.get('summary'),
        'recommended_actions': result.get('recommended_actions') or [],
        'classification_match': cls_match,
        'response_category_match': cat_match,
        'ai_understanding_accuracy': round(score, 4) if score is not None else None,
        'sampled_event_count': len(payload.get('events') or []),
        'expected_classifications': sorted(expected_cls_set),
        'expected_response_categories': sorted(expected_cat_set),
        'ai_api_url': ai_api_url,
    }


def _build_metric1_feature_detection(
    scenario: str,
    records: List[Dict[str, Any]],
    pcap_evidence: Dict[str, Any],
    scenario_evidence: Dict[str, Any],
) -> Dict[str, Any]:
    blob = ' '.join(
        ' '.join([
            _lower(r.get('command')),
            _lower(r.get('process')),
            _lower(r.get('file_path')),
            _lower(r.get('rule_description')),
            _lower(r.get('event_action')),
        ])
        for r in records
    )

    if _is_lsass_scenario(scenario):
        tool_keywords = [
            'sharpdump',
            'procdump',
            'nanodump',
            'dumpert',
            'mimikatz',
            'sekurlsa',
            'comsvcs',
            'rundll32',
            'logonpasswords',
        ]
        tool_present = any(k in blob for k in tool_keywords)
        features = [
            {
                'id': 'tool_staging_sharpdump',
                'label': '凭据导出工具落地',
                'detected': tool_present,
            },
            {
                'id': 'tool_execution_sharpdump',
                'label': '凭据导出工具执行',
                'detected': (tool_present and 'process create' in blob) or any(
                    k in blob for k in ['powershell', 'cmd.exe', 'rundll32']
                ),
            },
            {
                'id': 'lsass_memory_access',
                'label': 'LSASS 内存访问行为',
                'detected': ('process accessed' in blob and 'lsass.exe' in blob),
            },
            {
                'id': 'credential_dump_semantics',
                'label': '凭据导出语义命中',
                'detected': any(k in blob for k in ['credential', 'dump', 'minidump', 'seDebugPrivilege'.lower()]),
            },
            {
                'id': 'network_tool_transfer',
                'label': '工具传输/外联证据',
                'detected': bool(scenario_evidence.get('http_executable_download')) or bool(pcap_evidence.get('contains_network_control_channel')),
            },
        ]
        metric_name = '关键恶意特征检出率（LSASS）'
        metric_formula = '命中的关键行为特征数 / 关键行为特征总数'
    elif _is_apt29_scenario(scenario):
        features = [
            {
                'id': 'apt_exec_powershell_wmi',
                'label': 'PowerShell/WMI 执行',
                'detected': scenario_evidence.get('apt_powershell_exec', 0) > 0 or scenario_evidence.get('apt_wmi_remote', 0) > 0,
            },
            {
                'id': 'apt_credential_access',
                'label': '凭据访问迹象',
                'detected': scenario_evidence.get('apt_credential_access', 0) > 0 or any(k in blob for k in ['lsass', 'mimikatz', 'sekurlsa', 'rubeus']),
            },
            {
                'id': 'apt_lateral_movement',
                'label': '横向移动（SMB/RPC/WinRM）',
                'detected': scenario_evidence.get('apt_lateral_smb_rpc', 0) > 0 or scenario_evidence.get('zeek_lateral_signals', 0) > 0,
            },
            {
                'id': 'apt_c2_or_transfer',
                'label': 'C2/下载传输',
                'detected': scenario_evidence.get('apt_c2_transfer', 0) > 0 or scenario_evidence.get('zeek_http_transfer_signals', 0) > 0,
            },
            {
                'id': 'apt_persistence_or_evasion',
                'label': '持久化/规避痕迹',
                'detected': scenario_evidence.get('apt_persistence_changes', 0) > 0 or any(k in blob for k in ['schtasks', 'service', 'registry']),
            },
        ]
        metric_name = '关键TTP检出率（APT29）'
        metric_formula = '命中的关键TTP特征数 / 关键TTP特征总数'
    else:
        features = [
            {
                'id': 'aad_cert_or_secret_change',
                'label': 'AAD 证书/密钥变更',
                'detected': scenario_evidence.get('aad_cert_secret_update', 0) > 0,
            },
            {
                'id': 'ldap_recon',
                'label': 'LDAP 枚举检索',
                'detected': scenario_evidence.get('ldap_search_events', 0) > 0,
            },
            {
                'id': 'adfs_token_surface',
                'label': 'ADFS 令牌面事件',
                'detected': scenario_evidence.get('adfs_events', 0) > 0,
            },
            {
                'id': 'delegated_grant_or_replication',
                'label': '委派授权/目录复制行为',
                'detected': scenario_evidence.get('delegated_permission_grants', 0) > 0,
            },
            {
                'id': 'mailbox_access',
                'label': '邮箱访问行为',
                'detected': scenario_evidence.get('mail_access_events', 0) > 0,
            },
        ]
        metric_name = '关键恶意特征检出率（GoldenSAML）'
        metric_formula = '命中的关键行为特征数 / 关键行为特征总数'

    total = len(features)
    hit = sum(1 for f in features if f['detected'])
    return {
        'name': metric_name,
        'formula': metric_formula,
        'feature_count': total,
        'detected_feature_count': hit,
        'detection_rate': round(hit / total, 4) if total else None,
        'features': features,
    }


def _build_metric2_chain_completion(
    scenario: str,
    metric1: Dict[str, Any],
    stage_summary: Dict[str, Any],
    observations: Dict[str, Any],
) -> Dict[str, Any]:
    path = set(stage_summary.get('path') or [])
    commands = ' '.join(observations.get('command_samples') or []).lower()

    if _is_lsass_scenario(scenario):
        steps = [
            {
                'id': 'payload_or_tool_staging',
                'label': '工具落地/准备',
                'detected': any(f['id'] == 'tool_staging_sharpdump' and f['detected'] for f in metric1['features']),
            },
            {
                'id': 'credential_access_lsass',
                'label': '凭据访问（LSASS）',
                'detected': any(f['id'] == 'lsass_memory_access' and f['detected'] for f in metric1['features']) or ('Credential Access' in path),
            },
            {
                'id': 'collection_dump_semantics',
                'label': '凭据收集/导出语义',
                'detected': any(f['id'] == 'credential_dump_semantics' and f['detected'] for f in metric1['features']) or ('Collection' in path),
            },
            {
                'id': 'post_exploitation_network',
                'label': '后续网络控制/传输',
                'detected': any(f['id'] == 'network_tool_transfer' and f['detected'] for f in metric1['features']),
            },
        ]
    elif _is_apt29_scenario(scenario):
        steps = [
            {
                'id': 'initial_execution',
                'label': '初始执行',
                'detected': any(f['id'] == 'apt_exec_powershell_wmi' and f['detected'] for f in metric1['features']) or ('Execution' in path),
            },
            {
                'id': 'credential_discovery_access',
                'label': '凭据访问/侦察',
                'detected': any(f['id'] == 'apt_credential_access' and f['detected'] for f in metric1['features']) or ('Credential Access' in path) or ('Discovery' in path),
            },
            {
                'id': 'lateral_movement',
                'label': '横向移动',
                'detected': any(f['id'] == 'apt_lateral_movement' and f['detected'] for f in metric1['features']) or ('Lateral Movement' in path),
            },
            {
                'id': 'command_control_or_transfer',
                'label': '命令控制/数据传输',
                'detected': any(f['id'] == 'apt_c2_or_transfer' and f['detected'] for f in metric1['features']) or ('Exfiltration' in path),
            },
            {
                'id': 'persistence_or_evasion',
                'label': '持久化/规避',
                'detected': any(f['id'] == 'apt_persistence_or_evasion' and f['detected'] for f in metric1['features']) or ('Persistence' in path) or ('Defense Evasion' in path),
            },
        ]
    else:
        steps = [
            {
                'id': 'adfs_identity_surface',
                'label': 'ADFS 身份面触达',
                'detected': any(f['id'] == 'adfs_token_surface' and f['detected'] for f in metric1['features']),
            },
            {
                'id': 'token_or_cert_manipulation',
                'label': '证书/密钥操纵',
                'detected': any(f['id'] == 'aad_cert_or_secret_change' and f['detected'] for f in metric1['features']),
            },
            {
                'id': 'directory_recon',
                'label': '目录枚举侦察',
                'detected': any(f['id'] == 'ldap_recon' and f['detected'] for f in metric1['features']) or ('Discovery' in path),
            },
            {
                'id': 'permission_abuse',
                'label': '权限滥用/复制',
                'detected': any(f['id'] == 'delegated_grant_or_replication' and f['detected'] for f in metric1['features']),
            },
            {
                'id': 'mail_access_impact',
                'label': '邮箱访问影响',
                'detected': any(f['id'] == 'mailbox_access' and f['detected'] for f in metric1['features']) or ('mailitemsaccessed' in commands),
            },
        ]

    total = len(steps)
    hit = sum(1 for s in steps if s['detected'])
    return {
        'name': '攻击链还原完整度',
        'formula': '命中的攻击步骤数 / 攻击步骤总数',
        'step_count': total,
        'completed_step_count': hit,
        'completion_rate': round(hit / total, 4) if total else None,
        'steps': steps,
    }


def _build_metric3_alert_compression(total_records: int, attack_slice: int) -> Dict[str, Any]:
    def _calc(raw: int) -> Dict[str, Any]:
        ratio = 1 - (1 / raw) if raw > 0 else None
        return {
            'raw_alert_count': raw,
            'aggregated_scenario_count': 1 if raw > 0 else 0,
            'alert_compression_ratio': round(ratio, 4) if ratio is not None else None,
        }

    return {
        'name': '告警压缩率',
        'formula': '1 - 聚合场景数 / 原始告警数',
        'all_log_view': _calc(total_records),
        'attack_slice_view': _calc(attack_slice),
    }


def _build_metric4_mitigation(response_plan: Dict[str, Any], expected_actions: List[str]) -> Dict[str, Any]:
    generated = [str(x) for x in (response_plan.get('automated_actions') or [])]
    generated_set = set(generated)
    expected_set = set(expected_actions)

    correct = [a for a in generated if a in expected_set]
    decision_total = len(generated)
    decision_accuracy = (len(correct) / decision_total) if decision_total else None

    targets = response_plan.get('response_targets') or {}

    def _ready(action: str) -> bool:
        if action == 'block_ip':
            return bool(targets.get('src_ips') or targets.get('dst_ips'))
        if action == 'isolate_host':
            return bool(targets.get('hosts'))
        if action == 'quarantine_file':
            return bool(targets.get('files'))
        if action == 'kill_process':
            return bool(targets.get('processes'))
        return False

    rows = [{'action': a, 'target_ready': _ready(a)} for a in generated]
    ready_count = sum(1 for r in rows if r['target_ready'])
    target_resolution_rate = (ready_count / decision_total) if decision_total else None

    return {
        'name': '自动化处置成功率（决策口径）',
        'formula': '正确动作数 / 生成动作总数',
        'expected_actions': expected_actions,
        'generated_actions': generated,
        'decision_count': decision_total,
        'correct_action_count': len(correct),
        'decision_accuracy': round(decision_accuracy, 4) if decision_accuracy is not None else None,
        'missing_actions': [a for a in expected_actions if a not in generated_set],
        'unexpected_actions': [a for a in generated if a not in expected_set],
        'target_resolution_rate': round(target_resolution_rate, 4) if target_resolution_rate is not None else None,
        'target_rows': rows,
        'execution_success_rate': None,
        'execution_note': '未接入动作执行回执，执行成功率暂记 N/A。',
    }


def _evaluate_scenario(
    name: str,
    cfg: Dict[str, Any],
    use_tcpdump: bool,
    ai_api_url: str,
    ai_timeout: int,
) -> Dict[str, Any]:
    all_records: List[Dict[str, Any]] = []
    source_stats: List[Dict[str, Any]] = []
    scenario_evidence: Dict[str, Any] = {}

    if _is_lsass_scenario(name):
        host_records, host_stats = _normalize_lsass_host_json(cfg['sources'][0])
        zeek_records, zeek_stats, zeek_evidence = _normalize_lsass_zeek(cfg['sources'][1])
        all_records.extend(host_records)
        all_records.extend(zeek_records)
        source_stats.extend([host_stats, zeek_stats])
        scenario_evidence.update(zeek_evidence)
    elif _is_apt29_scenario(name):
        eval_records, eval_stats, eval_evidence = _normalize_apt29_eval(cfg['sources'][0])
        all_records.extend(eval_records)
        source_stats.append(eval_stats)
        for k, v in eval_evidence.items():
            scenario_evidence[k] = scenario_evidence.get(k, 0) + int(v)

        for src in cfg['sources'][1:]:
            zeek_records, zeek_stats, zeek_evidence = _normalize_apt29_zeek_json(src)
            all_records.extend(zeek_records)
            source_stats.append(zeek_stats)
            for k, v in zeek_evidence.items():
                scenario_evidence[k] = scenario_evidence.get(k, 0) + int(v)
    else:
        for src in cfg['sources']:
            records, stats, evidence = _normalize_golden_source(src)
            all_records.extend(records)
            source_stats.append(stats)
            for k, v in evidence.items():
                scenario_evidence[k] = scenario_evidence.get(k, 0) + int(v)

    all_records.sort(key=lambda r: r['timestamp'])
    pcap_evidence = _extract_pcap_evidence(cfg.get('pcap'), use_tcpdump=use_tcpdump)

    attack_slice = _select_attack_slice(name, all_records)
    timeline = _to_timeline(attack_slice)

    stage_summary = analyzer.build_stage_summary(timeline)
    mitre_summary = analyzer.build_chain_mitre_summary(timeline)
    observations = _extract_observations(attack_slice)

    response_plan = analyzer.build_chain_response_plan(
        stage_summary=stage_summary,
        severity='critical' if attack_slice else 'medium',
        risk_score=95 if attack_slice else 40,
        lateral_movement=('Lateral Movement' in set(stage_summary.get('path') or [])),
        involved_agents=sorted({r['agent_name'] for r in attack_slice if r.get('agent_name') not in (None, '', UNKNOWN)}),
        attacker_ips=[r['src_ip'] for r in attack_slice if r.get('src_ip') not in (None, '', UNKNOWN)],
        dst_ips=[r['dst_ip'] for r in attack_slice if r.get('dst_ip') not in (None, '', UNKNOWN)],
        files=[r['file_path'] for r in attack_slice if r.get('file_path') not in (None, '', UNKNOWN)],
        processes=[r['process'] for r in attack_slice if r.get('process') not in (None, '', UNKNOWN)],
        affected_users=[r['user'] for r in attack_slice if r.get('user') not in (None, '', UNKNOWN)],
    )

    metric1 = _build_metric1_feature_detection(name, attack_slice, pcap_evidence, scenario_evidence)
    metric2 = _build_metric2_chain_completion(name, metric1, stage_summary, observations)
    metric3 = _build_metric3_alert_compression(len(all_records), len(attack_slice))
    metric4 = _build_metric4_mitigation(response_plan, cfg['expected_actions'])
    metric5 = _build_metric5_ai_understanding(
        scenario=name,
        records=attack_slice,
        expected_classifications=cfg.get('expected_ai_classifications') or [],
        expected_response_categories=cfg.get('expected_ai_response_categories') or [],
        ai_api_url=ai_api_url,
        ai_timeout=ai_timeout,
    )

    return {
        'evaluated_at': _now_iso(),
        'scenario': name,
        'title': cfg['title'],
        'sources': {
            'inputs': [str(p) for p in cfg['sources']],
            'pcap': str(cfg['pcap']) if cfg.get('pcap') else None,
            'stats': source_stats,
        },
        'record_counts': {
            'all_records': len(all_records),
            'attack_slice': len(attack_slice),
        },
        'pcap_evidence': pcap_evidence,
        'scenario_evidence': scenario_evidence,
        'observations': observations,
        'stage_summary': stage_summary,
        'mitre_summary': mitre_summary,
        'response_plan': response_plan,
        'metrics': {
            'metric1_feature_detection': metric1,
            'metric2_chain_completion': metric2,
            'metric3_alert_compression': metric3,
            'metric4_automated_mitigation': metric4,
            'metric5_ai_understanding': metric5,
        },
        'recommended_statement': (
            f"{cfg['title']} 场景下，关键特征检出率 {((metric1.get('detection_rate') or 0)*100):.1f}% ，"
            f"攻击链还原完整度 {((metric2.get('completion_rate') or 0)*100):.1f}% ，"
            f"告警压缩率（攻击切片） {((metric3['attack_slice_view'].get('alert_compression_ratio') or 0)*100):.1f}% ，"
            f"处置决策正确率 {((metric4.get('decision_accuracy') or 0)*100):.1f}% ，"
            f"AI事件理解准确率 {((metric5.get('ai_understanding_accuracy') or 0)*100):.1f}% 。"
        ),
    }


def _render_markdown(report: Dict[str, Any]) -> str:
    m1 = report['metrics']['metric1_feature_detection']
    m2 = report['metrics']['metric2_chain_completion']
    m3 = report['metrics']['metric3_alert_compression']
    m4 = report['metrics']['metric4_automated_mitigation']
    m5 = report['metrics']['metric5_ai_understanding']
    m5_acc = m5.get('ai_understanding_accuracy')
    m5_acc_text = f'{m5_acc:.2%}' if m5_acc is not None else 'N/A'

    lines = [
        f"# {report['title']} 五指标评测报告",
        '',
        f"- 场景ID: `{report['scenario']}`",
        f"- 评测时间: `{report['evaluated_at']}`",
        '',
        '## 五指标结果',
        '',
        f"- 指标1（{m1['name']}）: `{m1['detection_rate']:.2%}` ({m1['detected_feature_count']}/{m1['feature_count']})",
        f"- 指标2（攻击链还原完整度）: `{m2['completion_rate']:.2%}` ({m2['completed_step_count']}/{m2['step_count']})",
        f"- 指标3（告警压缩率-全量）: `{m3['all_log_view']['alert_compression_ratio']:.2%}`",
        f"- 指标3（告警压缩率-切片）: `{m3['attack_slice_view']['alert_compression_ratio']:.2%}`",
        f"- 指标4（自动化处置决策正确率）: `{m4['decision_accuracy']:.2%}`",
        f"- 指标4（目标解析率）: `{m4['target_resolution_rate']:.2%}`",
        f"- 指标5（AI事件理解准确率）: `{m5_acc_text}`",
        f"- 指标5（AI调用状态）: `{m5.get('status', 'unknown')}`",
        '',
        '## 指标1特征命中',
        '',
    ]

    for feature in m1['features']:
        lines.append(f"- `{feature['id']}` | {feature['label']} | 命中=`{feature['detected']}`")

    lines.extend([
        '',
        '## 指标2链路步骤命中',
        '',
    ])

    for step in m2['steps']:
        lines.append(f"- `{step['id']}` | {step['label']} | 命中=`{step['detected']}`")

    lines.extend([
        '',
        '## 指标5 AI判别',
        '',
        f"- classification: `{m5.get('classification', 'N/A')}`",
        f"- response_category: `{m5.get('response_category', 'N/A')}`",
        f"- classification_match: `{m5.get('classification_match')}`",
        f"- response_category_match: `{m5.get('response_category_match')}`",
    ])
    if m5.get('reason'):
        lines.append(f"- reason: `{m5.get('reason')}`")

    lines.extend([
        '',
        '## 结论',
        '',
        f"- {report['recommended_statement']}",
        '',
    ])
    return '\n'.join(lines) + '\n'


def _render_overview_md(overview: Dict[str, Any]) -> str:
    def _fmt_pct(value: Optional[float]) -> str:
        return f'{value:.2%}' if value is not None else 'N/A'

    lines = [
        '# 场景五指标总览',
        '',
        f"- 生成时间: `{overview['evaluated_at']}`",
        '',
    ]
    for row in overview['scenarios']:
        lines.extend([
            f"## {row['title']}",
            f"- 指标1 关键特征检出率: `{_fmt_pct(row['metric1_detection_rate'])}`",
            f"- 指标2 攻击链还原完整度: `{_fmt_pct(row['metric2_chain_completion_rate'])}`",
            f"- 指标3 告警压缩率(全量/切片): `{_fmt_pct(row['metric3_alert_compression_all'])}` / `{_fmt_pct(row['metric3_alert_compression_attack'])}`",
            f"- 指标4 自动化处置(正确率/目标解析率): `{_fmt_pct(row['metric4_decision_accuracy'])}` / `{_fmt_pct(row['metric4_target_resolution_rate'])}`",
            f"- 指标5 AI事件理解准确率: `{_fmt_pct(row['metric5_ai_understanding_accuracy'])}` (状态: `{row['metric5_status']}`)",
            '',
        ])

    agg = overview['aggregate']
    lines.extend([
        '## 聚合均值',
        '',
        f"- 指标1均值: `{_fmt_pct(agg['avg_metric1_detection_rate'])}`",
        f"- 指标2均值: `{_fmt_pct(agg['avg_metric2_chain_completion_rate'])}`",
        f"- 指标3均值(全量/切片): `{_fmt_pct(agg['avg_metric3_alert_compression_all'])}` / `{_fmt_pct(agg['avg_metric3_alert_compression_attack'])}`",
        f"- 指标4均值(正确率/目标解析率): `{_fmt_pct(agg['avg_metric4_decision_accuracy'])}` / `{_fmt_pct(agg['avg_metric4_target_resolution_rate'])}`",
        f"- 指标5均值(AI事件理解准确率): `{_fmt_pct(agg['avg_metric5_ai_understanding_accuracy'])}`",
        '',
    ])
    return '\n'.join(lines) + '\n'


def _mean(values: Iterable[Optional[float]]) -> Optional[float]:
    vals = [v for v in values if v is not None]
    return (sum(vals) / len(vals)) if vals else None


def main() -> int:
    parser = argparse.ArgumentParser(description='Run five-metric evaluation for selected scenarios.')
    parser.add_argument('--scenario', choices=['all'] + sorted(SCENARIOS.keys()), default='all')
    parser.add_argument('--output-dir', default='/opt/ai-validation/results/scenario-four-metrics')
    parser.add_argument('--no-tcpdump', action='store_true', help='Skip tcpdump parsing for pcap evidence.')
    parser.add_argument('--ai-api-url', default='http://127.0.0.1:8088/ai/analyze', help='AI analyze endpoint used for metric5')
    parser.add_argument('--ai-timeout', type=int, default=180, help='timeout seconds for metric5 AI request')
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    selected = sorted(SCENARIOS.keys()) if args.scenario == 'all' else [args.scenario]

    scenario_reports: Dict[str, Dict[str, Any]] = {}
    for scenario in selected:
        report = _evaluate_scenario(
            scenario,
            SCENARIOS[scenario],
            use_tcpdump=not args.no_tcpdump,
            ai_api_url=args.ai_api_url,
            ai_timeout=args.ai_timeout,
        )
        scenario_reports[scenario] = report

        out_json = output_dir / f'{scenario}_four_metrics_report.json'
        out_md = output_dir / f'{scenario}_four_metrics_report.md'
        out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
        out_md.write_text(_render_markdown(report), encoding='utf-8')

    rows = []
    for scenario in selected:
        r = scenario_reports[scenario]
        m = r['metrics']
        row = {
            'scenario': scenario,
            'title': r['title'],
            'metric1_detection_rate': m['metric1_feature_detection']['detection_rate'],
            'metric2_chain_completion_rate': m['metric2_chain_completion']['completion_rate'],
            'metric3_alert_compression_all': m['metric3_alert_compression']['all_log_view']['alert_compression_ratio'],
            'metric3_alert_compression_attack': m['metric3_alert_compression']['attack_slice_view']['alert_compression_ratio'],
            'metric4_decision_accuracy': m['metric4_automated_mitigation']['decision_accuracy'],
            'metric4_target_resolution_rate': m['metric4_automated_mitigation']['target_resolution_rate'],
            'metric5_ai_understanding_accuracy': m['metric5_ai_understanding']['ai_understanding_accuracy'],
            'metric5_status': m['metric5_ai_understanding'].get('status', 'unknown'),
            'report_json': str(output_dir / f'{scenario}_four_metrics_report.json'),
            'report_md': str(output_dir / f'{scenario}_four_metrics_report.md'),
        }
        rows.append(row)

    overview = {
        'evaluated_at': _now_iso(),
        'scenario_count': len(rows),
        'scenarios': rows,
        'aggregate': {
            'avg_metric1_detection_rate': _mean(x['metric1_detection_rate'] for x in rows),
            'avg_metric2_chain_completion_rate': _mean(x['metric2_chain_completion_rate'] for x in rows),
            'avg_metric3_alert_compression_all': _mean(x['metric3_alert_compression_all'] for x in rows),
            'avg_metric3_alert_compression_attack': _mean(x['metric3_alert_compression_attack'] for x in rows),
            'avg_metric4_decision_accuracy': _mean(x['metric4_decision_accuracy'] for x in rows),
            'avg_metric4_target_resolution_rate': _mean(x['metric4_target_resolution_rate'] for x in rows),
            'avg_metric5_ai_understanding_accuracy': _mean(x['metric5_ai_understanding_accuracy'] for x in rows),
        },
    }

    overview_json = output_dir / 'scenario_four_metrics_overview.json'
    overview_md = output_dir / 'scenario_four_metrics_overview.md'
    overview_json.write_text(json.dumps(overview, ensure_ascii=False, indent=2), encoding='utf-8')
    overview_md.write_text(_render_overview_md(overview), encoding='utf-8')

    print(json.dumps({
        'output_dir': str(output_dir),
        'overview_json': str(overview_json),
        'overview_md': str(overview_md),
        'scenarios': rows,
        'aggregate': overview['aggregate'],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
