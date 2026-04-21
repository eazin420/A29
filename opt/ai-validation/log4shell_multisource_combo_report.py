#!/opt/ai-analysis-service/.venv/bin/python
"""Evaluate additional Log4Shell pcap/syslog combinations and generate report-ready metrics."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from xml.etree import ElementTree as ET

sys.path.insert(0, '/opt/ai-analysis-service')
import wazuh_attack_chain_analyzer as analyzer

UNKNOWN = 'unknown'

SCENARIOS: Dict[str, Dict[str, Any]] = {
    'jndi_reference': {
        'title': 'Log4Shell JNDI Reference',
        'pcap': Path('/opt/Security-Datasets/datasets/compound/Log4Shell/pcap_log4shell_cve2021_44228_jndi_reference.zip'),
        'sources': [
            Path('/opt/Security-Datasets/datasets/compound/Log4Shell/syslog_auoms_auditd_log4shell_cve2021_44228_jndi_reference.zip'),
            Path('/opt/Security-Datasets/datasets/compound/Log4Shell/syslog_sysmon_log4shell_cve2021_44228_jndi_reference.zip'),
            Path('/opt/Security-Datasets/datasets/compound/Log4Shell/vminsights_vmconnection_log4shell_cve2021_44228_jndi_reference.zip'),
        ],
    },
    'java_serialized_object': {
        'title': 'Log4Shell Java Serialized Object',
        'pcap': Path('/opt/Security-Datasets/datasets/compound/Log4Shell/pcap_log4shell_cve2021_44228_java_serialized.zip'),
        'sources': [
            Path('/opt/Security-Datasets/datasets/compound/Log4Shell/sysmon_log4shell_cve2021_44228_java_serialized_object.zip'),
            Path('/opt/Security-Datasets/datasets/compound/Log4Shell/securityauditing_log4shell_cve2021_44228_java_serialized_object.zip'),
        ],
    },
}

EXEC_MARKERS = (
    'bash -c', 'bash -i', 'base64 -d', 'powershell', 'cmd.exe',
    'runtime.getruntime().exec', 'string.fromcharcode',
)
SERIALIZED_MARKERS = (
    'javaserializeddata', 'beanfactory', 'javax.el.elprocessor',
    'scriptenginemanager', 'runtime.getruntime().exec',
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _coalesce(*values: Any, default: str = UNKNOWN) -> str:
    for value in values:
        if value not in (None, '', '-'):
            return str(value)
    return default


def _safe_lower(value: Any) -> str:
    return str(value or '').lower()


def _clean_text_sample(value: str, max_len: int = 240) -> str:
    cleaned = ''.join(ch if 32 <= ord(ch) < 127 else ' ' for ch in str(value))
    cleaned = re.sub(r'\s+', ' ', cleaned).strip()
    return cleaned[:max_len]


def _load_json_lines_from_zip(path: Path) -> List[Dict[str, Any]]:
    with zipfile.ZipFile(path, 'r') as zf:
        member = zf.namelist()[0]
        lines = zf.read(member).decode('utf-8', 'ignore').splitlines()
    records: List[Dict[str, Any]] = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            records.append(obj)
    return records


def _extract_kv(text: str, key: str) -> str:
    quoted = re.search(rf'{re.escape(key)}="([^"]*)"', text)
    if quoted:
        return quoted.group(1)
    plain = re.search(rf'{re.escape(key)}=([^\s]+)', text)
    if plain:
        return plain.group(1)
    return UNKNOWN


def _extract_cmdline(event_data: str) -> str:
    m = re.search(r'cmdline="(.+?)"\s+redactors=', event_data)
    if m:
        return m.group(1)
    return _extract_kv(event_data, 'cmdline')


def _parse_xml_data_fields(xml_text: str) -> Dict[str, str]:
    pairs = {
        match.group(1): match.group(2)
        for match in re.finditer(r'<Data Name="([^"]+)">([^<]*)</Data>', xml_text)
    }
    if pairs:
        return pairs

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return {}

    fields: Dict[str, str] = {}
    for node in root.findall('.//{*}Data'):
        name = node.attrib.get('Name')
        if not name:
            continue
        fields[name] = node.text or ''
    return fields


def _level_from_context(command: str, process: str, file_path: str, dst_ip: str, event_action: str) -> int:
    blob = ' '.join([_safe_lower(command), _safe_lower(process), _safe_lower(file_path), _safe_lower(event_action)])
    if any(marker in blob for marker in EXEC_MARKERS):
        return 12
    if any(marker in blob for marker in ('${jndi:', 'ldap://', 'javaSerializedData'.lower(), 'tomcat', 'vulnapp', 'log4j')):
        return 10
    if dst_ip not in (UNKNOWN, '0.0.0.0', '::'):
        return 7
    if 'network' in _safe_lower(event_action):
        return 6
    return 4


def _build_record(row: Dict[str, Any]) -> Dict[str, Any]:
    prepared = analyzer.prepare_event_record(row)
    return prepared


def _normalize_linux_sysmon(record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    xml_text = str(record.get('SyslogMessage') or '')
    if '<Event>' not in xml_text:
        return None

    try:
        xml = ET.fromstring(xml_text)
    except ET.ParseError:
        return None

    event_id = xml.findtext('./System/EventID') or '0'
    event_data = {node.attrib.get('Name', ''): node.text or '' for node in xml.findall('./EventData/Data')}

    event_action = {
        '1': 'process create',
        '3': 'network connect',
        '5': 'process terminate',
        '11': 'file create',
        '23': 'file delete',
    }.get(event_id, 'sysmon event')

    command = _coalesce(event_data.get('CommandLine'))
    process = _coalesce(event_data.get('Image'))
    file_path = _coalesce(event_data.get('TargetFilename'))
    user = _coalesce(event_data.get('User'))
    src_ip = _coalesce(event_data.get('SourceIp'), record.get('HostIP'))
    dst_ip = _coalesce(event_data.get('DestinationIp'))

    groups = ['linux', 'sysmon']
    if event_id == '1':
        groups.extend(['process_create', 'execution'])
    if event_id == '3':
        groups.append('network')
    if event_id == '11':
        groups.append('file_create')

    row = {
        'timestamp': analyzer.to_naive_dt(_coalesce(record.get('TimeGenerated'), record.get('EventTime'))),
        'agent_id': 'log4shell-combo',
        'agent_name': _coalesce(record.get('Computer'), record.get('HostName')),
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'user': user,
        'command': command,
        'process': process,
        'file_path': file_path,
        'event_action': event_action,
        'rule_level': _level_from_context(command, process, file_path, dst_ip, event_action),
        'rule_description': f'Linux Sysmon EventID {event_id}',
        'rule_id': f'linux-sysmon-{event_id}',
        'rule_groups': groups,
        'decoder': 'linux-sysmon',
        'location': 'syslog',
    }
    return _build_record(row)


def _normalize_auoms(record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if _safe_lower(record.get('EventType')) != 'auoms_execve':
        return None

    event_data = str(record.get('EventData') or record.get('SyslogMessage') or '')
    command = _coalesce(_extract_cmdline(event_data), _extract_kv(event_data, 'proctitle'))
    process = _coalesce(_extract_kv(event_data, 'exe'), record.get('ProcessName'))
    file_path = _coalesce(_extract_kv(event_data, 'name'))
    user = _coalesce(_extract_kv(event_data, 'user'))
    src_ip = _coalesce(record.get('HostIP'))

    row = {
        'timestamp': analyzer.to_naive_dt(_coalesce(record.get('TimeGenerated'), record.get('EventTime'))),
        'agent_id': 'log4shell-combo',
        'agent_name': _coalesce(record.get('Computer'), record.get('HostName')),
        'src_ip': src_ip,
        'dst_ip': UNKNOWN,
        'user': user,
        'command': command,
        'process': process,
        'file_path': file_path,
        'event_action': 'process create',
        'rule_level': _level_from_context(command, process, file_path, UNKNOWN, 'process create'),
        'rule_description': 'AUOMS audit execve',
        'rule_id': 'linux-auoms-execve',
        'rule_groups': ['linux', 'auditd', 'execution'],
        'decoder': 'auoms',
        'location': 'syslog',
    }
    return _build_record(row)


def _normalize_vminsights(record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if _safe_lower(record.get('Type')) != 'vmconnection':
        return None

    src_ip = _coalesce(record.get('SourceIp'))
    dst_ip = _coalesce(record.get('DestinationIp'), record.get('RemoteIp'))
    process = _coalesce(record.get('ProcessName'))
    dst_port = _coalesce(record.get('DestinationPort'))

    row = {
        'timestamp': analyzer.to_naive_dt(_coalesce(record.get('TimeGenerated'))),
        'agent_id': 'log4shell-combo',
        'agent_name': _coalesce(record.get('Computer')),
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'user': UNKNOWN,
        'command': f'connect {dst_ip}:{dst_port}',
        'process': process,
        'file_path': UNKNOWN,
        'event_action': 'network connect',
        'rule_level': _level_from_context(UNKNOWN, process, UNKNOWN, dst_ip, 'network connect'),
        'rule_description': 'VMInsights outbound connection',
        'rule_id': 'linux-vminsights-connection',
        'rule_groups': ['linux', 'network', 'vminsights'],
        'decoder': 'vminsights',
        'location': 'vminsights',
    }
    return _build_record(row)


def _normalize_windows_sysmon(record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if _safe_lower(record.get('Provider')) != 'microsoft-windows-sysmon':
        return None

    event_data_text = str(record.get('EventData') or '')
    try:
        event_data = json.loads(event_data_text) if event_data_text.strip().startswith('{') else {}
    except json.JSONDecodeError:
        event_data = {}

    event_id = str(record.get('EventID') or event_data.get('EventID') or '0')
    event_action = {
        '1': 'process create',
        '3': 'network connect',
        '5': 'process terminate',
        '7': 'module load',
        '11': 'file create',
        '12': 'registry create',
        '13': 'registry set',
        '22': 'dns query',
        '23': 'file delete',
    }.get(event_id, 'sysmon event')

    command = _coalesce(event_data.get('CommandLine'))
    process = _coalesce(event_data.get('Image'))
    file_path = _coalesce(event_data.get('TargetFilename'), event_data.get('TargetObject'))
    user = _coalesce(event_data.get('User'))
    src_ip = _coalesce(event_data.get('SourceIp'))
    dst_ip = _coalesce(event_data.get('DestinationIp'))

    groups = ['windows', 'sysmon']
    if event_id == '1':
        groups.extend(['process_create', 'execution'])
    if event_id == '3':
        groups.append('network')
    if event_id == '11':
        groups.append('file_create')

    row = {
        'timestamp': analyzer.to_naive_dt(_coalesce(record.get('TimeGenerated'))),
        'agent_id': 'log4shell-combo',
        'agent_name': _coalesce(record.get('Computer')),
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'user': user,
        'command': command,
        'process': process,
        'file_path': file_path,
        'event_action': event_action,
        'rule_level': _level_from_context(command, process, file_path, dst_ip, event_action),
        'rule_description': f'Windows Sysmon EventID {event_id}',
        'rule_id': f'windows-sysmon-{event_id}',
        'rule_groups': groups,
        'decoder': 'windows-sysmon',
        'location': 'windows-event',
    }
    return _build_record(row)


def _normalize_security_auditing(record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if _safe_lower(record.get('Type')) != 'securityevent':
        return None

    event_id = str(record.get('EventID') or '0')
    if event_id not in {'5156', '5158', '4688', '4689', '4656', '4663'}:
        return None

    fields = _parse_xml_data_fields(str(record.get('EventData') or ''))

    if event_id in {'5156', '5158'}:
        event_action = 'network connect'
    elif event_id in {'4688', '4689'}:
        event_action = 'process activity'
    else:
        event_action = 'object access'

    process = _coalesce(fields.get('Application'), fields.get('ProcessName'), record.get('ProcessName'))
    src_ip = _coalesce(fields.get('SourceAddress'))
    dst_ip = _coalesce(fields.get('DestAddress'))
    user = _coalesce(fields.get('SubjectUserName'), record.get('SubjectUserName'))
    command = _coalesce(record.get('Activity'))

    row = {
        'timestamp': analyzer.to_naive_dt(_coalesce(record.get('TimeGenerated'))),
        'agent_id': 'log4shell-combo',
        'agent_name': _coalesce(record.get('Computer')),
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'user': user,
        'command': command,
        'process': process,
        'file_path': _coalesce(fields.get('ObjectName')),
        'event_action': event_action,
        'rule_level': _level_from_context(command, process, _coalesce(fields.get('ObjectName')), dst_ip, event_action),
        'rule_description': _coalesce(record.get('Activity'), default=f'Security Event {event_id}'),
        'rule_id': f'windows-security-{event_id}',
        'rule_groups': ['windows', 'security_auditing', 'network' if event_id in {'5156', '5158'} else 'audit'],
        'decoder': 'windows-security',
        'location': 'security-event',
    }
    return _build_record(row)


def _normalize_source_zip(path: Path) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    raw = _load_json_lines_from_zip(path)
    normalized: List[Dict[str, Any]] = []

    name = path.name.lower()
    for record in raw:
        parsed: Optional[Dict[str, Any]] = None
        if 'syslog_sysmon' in name:
            parsed = _normalize_linux_sysmon(record)
        elif 'syslog_auoms_auditd' in name:
            parsed = _normalize_auoms(record)
        elif 'vminsights_vmconnection' in name:
            parsed = _normalize_vminsights(record)
        elif 'sysmon_' in name and 'java_serialized' in name:
            parsed = _normalize_windows_sysmon(record)
        elif 'securityauditing_' in name:
            parsed = _normalize_security_auditing(record)

        if parsed:
            normalized.append(parsed)

    return normalized, {
        'source_zip': str(path),
        'raw_record_count': len(raw),
        'normalized_record_count': len(normalized),
    }


def _extract_pcap_evidence(zip_path: Path, use_tcpdump: bool = True) -> Dict[str, Any]:
    with zipfile.ZipFile(zip_path, 'r') as zf:
        member = zf.namelist()[0]
        raw_bytes = zf.read(member)

    raw_text = raw_bytes.decode('latin1', 'ignore')
    tcpdump_stdout = ''
    tcpdump_stderr = ''

    if use_tcpdump:
        with tempfile.TemporaryDirectory() as tmp_dir:
            pcap_path = Path(tmp_dir) / member
            pcap_path.write_bytes(raw_bytes)
            proc = subprocess.run(
                ['tcpdump', '-A', '-nn', '-r', str(pcap_path)],
                capture_output=True,
                text=True,
                check=False,
                timeout=180,
            )
            tcpdump_stdout = proc.stdout or ''
            tcpdump_stderr = proc.stderr or ''

    search_text = '\n'.join([tcpdump_stdout, raw_text])
    lower_text = search_text.lower()

    jndi_matches = re.findall(r'\$\{jndi:[^\r\n]{0,1600}', search_text, flags=re.IGNORECASE)
    ldap_matches = re.findall(r'ldap://([0-9a-zA-Z\.\-:]+):(\d+)(/[\w\-\.,=:%+@/]*)?', search_text, flags=re.IGNORECASE)
    http_matches = re.findall(r'\b(GET|POST)\s+([^\s]+)\s+HTTP/\d\.\d', search_text, flags=re.IGNORECASE)
    flow_matches = re.findall(r'IP\s+([0-9a-fA-F:\.]+)\.(\d+)\s*>\s*([0-9a-fA-F:\.]+)\.(\d+):', tcpdump_stdout)

    ldap_endpoints = []
    for host, port, path in ldap_matches:
        endpoint = _clean_text_sample(f'ldap://{host}:{port}{path or ""}', max_len=260)
        if endpoint not in ldap_endpoints:
            ldap_endpoints.append(endpoint)

    ip_flows = []
    for src, sport, dst, dport in flow_matches:
        ip_flows.append({'src_ip': src, 'src_port': sport, 'dst_ip': dst, 'dst_port': dport})

    serialized_hits = [marker for marker in SERIALIZED_MARKERS if marker in lower_text]
    execution_hits = [marker for marker in EXEC_MARKERS if marker in lower_text]

    return {
        'pcap_zip': str(zip_path),
        'pcap_member': member,
        'parser': 'tcpdump+raw' if tcpdump_stdout else 'raw-bytes-only',
        'tcpdump_stderr': _clean_text_sample(tcpdump_stderr, max_len=320),
        'contains_jndi_payload': bool(jndi_matches or 'jndi:ldap://' in lower_text),
        'contains_ldap': bool(ldap_endpoints),
        'contains_http_requests': bool(http_matches),
        'contains_serialized_object_markers': bool(serialized_hits),
        'contains_execution_markers': bool(execution_hits),
        'jndi_payload_samples': [_clean_text_sample(x) for x in jndi_matches[:3]],
        'ldap_endpoint_samples': ldap_endpoints[:6],
        'http_request_samples': [f'{m[0].upper()} {m[1]}' for m in http_matches[:10]],
        'ip_flows': ip_flows[:20],
        'serialized_marker_hits': serialized_hits,
        'execution_marker_hits': execution_hits,
    }


def _build_pcap_synthetic_records(
    evidence: Dict[str, Any],
    base_timestamp: Optional[Any],
    scenario: str,
) -> List[Dict[str, Any]]:
    if base_timestamp is None:
        base_ts = analyzer.to_naive_dt(datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))
    else:
        base_ts = analyzer.to_naive_dt(str(base_timestamp))

    records: List[Dict[str, Any]] = []
    offset = 0

    first_flow = (evidence.get('ip_flows') or [{}])[0]
    src_ip = _coalesce(first_flow.get('src_ip'))
    dst_ip = _coalesce(first_flow.get('dst_ip'))

    if evidence.get('contains_jndi_payload'):
        command = _coalesce((evidence.get('jndi_payload_samples') or [UNKNOWN])[0])
        row = {
            'timestamp': base_ts + timedelta(seconds=offset),
            'agent_id': 'pcap-sensor',
            'agent_name': f'{scenario}-pcap',
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'user': UNKNOWN,
            'command': command,
            'process': 'java',
            'file_path': UNKNOWN,
            'event_action': 'http request',
            'rule_level': 12,
            'rule_description': 'PCAP detected JNDI payload in HTTP request',
            'rule_id': 'pcap-jndi-payload',
            'rule_groups': ['network', 'pcap', 'web', 'exploit'],
            'decoder': 'pcap',
            'location': 'pcap',
        }
        records.append(_build_record(row))
        offset += 1

    if evidence.get('contains_ldap'):
        row = {
            'timestamp': base_ts + timedelta(seconds=offset),
            'agent_id': 'pcap-sensor',
            'agent_name': f'{scenario}-pcap',
            'src_ip': src_ip,
            'dst_ip': _coalesce((evidence.get('ldap_endpoint_samples') or [UNKNOWN])[0].split('://')[-1].split(':')[0]),
            'user': UNKNOWN,
            'command': _coalesce((evidence.get('ldap_endpoint_samples') or [UNKNOWN])[0]),
            'process': 'java',
            'file_path': UNKNOWN,
            'event_action': 'network connect',
            'rule_level': 10,
            'rule_description': 'PCAP detected LDAP callback/lookup',
            'rule_id': 'pcap-ldap-callback',
            'rule_groups': ['network', 'pcap', 'ldap'],
            'decoder': 'pcap',
            'location': 'pcap',
        }
        records.append(_build_record(row))
        offset += 1

    if evidence.get('contains_serialized_object_markers') or evidence.get('contains_execution_markers'):
        row = {
            'timestamp': base_ts + timedelta(seconds=offset),
            'agent_id': 'pcap-sensor',
            'agent_name': f'{scenario}-pcap',
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'user': UNKNOWN,
            'command': _coalesce(' '.join((evidence.get('serialized_marker_hits') or []) + (evidence.get('execution_marker_hits') or []))),
            'process': 'java',
            'file_path': UNKNOWN,
            'event_action': 'payload execute',
            'rule_level': 12,
            'rule_description': 'PCAP payload indicates serialized/object-based code execution intent',
            'rule_id': 'pcap-serialized-exec',
            'rule_groups': ['execution', 'pcap', 'serialized'],
            'decoder': 'pcap',
            'location': 'pcap',
        }
        records.append(_build_record(row))

    return records


def _extract_observations(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    commands = [str(r.get('command')) for r in records if r.get('command') not in (None, '', UNKNOWN)]
    processes = sorted({str(r.get('process')) for r in records if r.get('process') not in (None, '', UNKNOWN)})
    dst_ips = sorted({str(r.get('dst_ip')) for r in records if r.get('dst_ip') not in (None, '', UNKNOWN)})
    src_ips = sorted({str(r.get('src_ip')) for r in records if r.get('src_ip') not in (None, '', UNKNOWN)})
    files = sorted({str(r.get('file_path')) for r in records if r.get('file_path') not in (None, '', UNKNOWN)})

    return {
        'command_samples': commands[:10],
        'processes': processes,
        'src_ips': src_ips,
        'destination_ips': dst_ips,
        'files': files,
    }


def _select_attack_slice(records: List[Dict[str, Any]], attacker_ips: List[str]) -> List[Dict[str, Any]]:
    selected: List[Dict[str, Any]] = []
    attacker_set = {ip for ip in attacker_ips if ip and ip != UNKNOWN}

    for record in records:
        command = _safe_lower(record.get('command'))
        process = _safe_lower(record.get('process'))
        file_path = _safe_lower(record.get('file_path'))
        stage = str(record.get('attack_stage') or '')
        dst_ip = str(record.get('dst_ip') or '')
        score = int(record.get('rule_level') or 0)

        if any(marker in command for marker in EXEC_MARKERS):
            selected.append(record)
            continue
        if any(marker in process for marker in ('java', 'bash', 'powershell', 'tomcat', 'cmd.exe')):
            selected.append(record)
            continue
        if any(marker in file_path for marker in ('vulnapp', 'log4j', '.class', '.jsp', '.php')):
            selected.append(record)
            continue
        if dst_ip in attacker_set:
            selected.append(record)
            continue
        if stage in {'Initial Access', 'Execution', 'Persistence'} and score >= 6:
            selected.append(record)
            continue

    selected.sort(key=lambda item: item['timestamp'])
    return selected


def _to_timeline(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    timeline: List[Dict[str, Any]] = []
    for record in records:
        timeline.append({
            'timestamp': record['timestamp'].isoformat(),
            'agent_id': record['agent_id'],
            'agent_name': record['agent_name'],
            'src_ip': record['src_ip'],
            'dst_ip': record['dst_ip'],
            'user': record['user'],
            'command': record['command'],
            'process': record['process'],
            'file_path': record['file_path'],
            'event_action': record['event_action'],
            'rule_id': record['rule_id'],
            'rule_level': int(record['rule_level']),
            'rule_description': record['rule_description'],
            'decoder': record['decoder'],
            'location': record['location'],
            'attack_stage': record['attack_stage'],
            'stage_confidence': record['stage_confidence'],
            'stage_reason': record['stage_reason'],
            'attack_stage_candidates': record['attack_stage_candidates'],
            'stage_score_map': record['stage_score_map'],
            'stage_reasons': record['stage_reasons'],
            'mitre_tactics': record['mitre_tactics'],
            'mitre_techniques': record['mitre_techniques'],
            'mitre_technique_ids': record['mitre_technique_ids'],
            'mitre_reason': record['mitre_reason'],
        })
    return timeline


def _rate(steps: List[Dict[str, Any]]) -> Dict[str, Any]:
    total = len(steps)
    hit = sum(1 for step in steps if step.get('detected_by_system'))
    return {
        'step_count': total,
        'completed_step_count': hit,
        'completion_rate': round(hit / total, 4) if total else None,
    }


def _build_chain_metrics(
    scenario: str,
    pcap_evidence: Dict[str, Any],
    stage_summary: Dict[str, Any],
    observations: Dict[str, Any],
) -> Dict[str, Any]:
    path = set(stage_summary.get('path') or [])
    commands = ' '.join(observations.get('command_samples') or []).lower()
    dst_ips = set(observations.get('destination_ips') or [])

    known_ldap_hosts = {
        item.split('://')[-1].split(':')[0]
        for item in (pcap_evidence.get('ldap_endpoint_samples') or [])
        if '://' in item
    }

    execution_hit = (
        'Execution' in path
        or any(marker in commands for marker in EXEC_MARKERS)
        or pcap_evidence.get('contains_execution_markers', False)
    )

    steps = [
        {
            'step_id': 'jndi_injection',
            'label': 'JNDI 注入',
            'present_in_dataset': True,
            'detected_by_system': bool(pcap_evidence.get('contains_jndi_payload')),
            'evidence': 'PCAP 中发现 `${jndi:...}` 请求载荷。',
        },
        {
            'step_id': 'ldap_or_object_fetch',
            'label': 'LDAP 回连 / 恶意对象加载',
            'present_in_dataset': True,
            'detected_by_system': bool(pcap_evidence.get('contains_ldap')) or bool(pcap_evidence.get('contains_serialized_object_markers')),
            'evidence': 'PCAP/LDAP 回连与序列化对象特征命中。',
        },
        {
            'step_id': 'command_execution',
            'label': '命令执行',
            'present_in_dataset': True,
            'detected_by_system': execution_hit,
            'evidence': '阶段路径或命令特征命中 Execution。',
        },
        {
            'step_id': 'post_exploitation_channel',
            'label': '后渗透通道',
            'present_in_dataset': True,
            'detected_by_system': bool(dst_ips & known_ldap_hosts) or ('bash -i' in commands) or ('powershell' in commands),
            'evidence': '命中外联目标或反连/PowerShell 后渗透行为。',
        },
    ]

    rate = _rate(steps)
    return {
        'scenario': scenario,
        'steps': steps,
        **rate,
    }


def _compression(total_alerts: int, aggregated_scenarios: int = 1) -> Dict[str, Any]:
    ratio = 1 - (aggregated_scenarios / total_alerts) if total_alerts else None
    return {
        'raw_alert_count': total_alerts,
        'aggregated_scenario_count': aggregated_scenarios,
        'compressed_alert_count': max(0, total_alerts - aggregated_scenarios),
        'alert_compression_ratio': round(ratio, 4) if ratio is not None else None,
    }


def _build_mitigation_metrics(response_plan: Dict[str, Any]) -> Dict[str, Any]:
    expected_actions = ['block_ip', 'isolate_host', 'quarantine_file', 'kill_process']
    generated_actions = [str(x) for x in (response_plan.get('automated_actions') or [])]

    expected_set = set(expected_actions)
    generated_set = set(generated_actions)

    correct_actions = [a for a in generated_actions if a in expected_set]
    missing_actions = [a for a in expected_actions if a not in generated_set]
    unexpected_actions = [a for a in generated_actions if a not in expected_set]

    decision_total = len(generated_actions)
    decision_correct = len(correct_actions)
    decision_accuracy = (decision_correct / decision_total) if decision_total else None

    targets = response_plan.get('response_targets') or {}

    def _target_ready(action: str) -> bool:
        if action == 'block_ip':
            return bool(targets.get('src_ips') or targets.get('dst_ips'))
        if action == 'isolate_host':
            return bool(targets.get('hosts'))
        if action == 'quarantine_file':
            return bool(targets.get('files'))
        if action == 'kill_process':
            return bool(targets.get('processes'))
        return False

    ready_rows = [{'action': action, 'target_ready': _target_ready(action)} for action in generated_actions]
    ready_count = sum(1 for row in ready_rows if row['target_ready'])
    target_resolution_rate = (ready_count / decision_total) if decision_total else None

    return {
        'scenario_expected_actions': expected_actions,
        'decision_level_assessment': {
            'generated_actions': generated_actions,
            'decision_count': decision_total,
            'correct_action_count': decision_correct,
            'decision_accuracy': round(decision_accuracy, 4) if decision_accuracy is not None else None,
            'missing_actions': missing_actions,
            'unexpected_actions': unexpected_actions,
        },
        'target_resolution_assessment': {
            'resolved_action_count': ready_count,
            'action_count': decision_total,
            'target_resolution_rate': round(target_resolution_rate, 4) if target_resolution_rate is not None else None,
            'rows': ready_rows,
            'response_targets': targets,
        },
        'execution_level_assessment': {
            'evaluated': False,
            'execution_success_rate': None,
            'reason': '当前组合评测仅评估策略与目标解析，未接入动作执行回执。',
        },
    }


def _evaluate_scenario(name: str, cfg: Dict[str, Any], use_tcpdump: bool) -> Dict[str, Any]:
    source_records: List[Dict[str, Any]] = []
    source_stats: List[Dict[str, Any]] = []

    for src in cfg['sources']:
        records, stats = _normalize_source_zip(src)
        source_records.extend(records)
        source_stats.append(stats)

    source_records.sort(key=lambda item: item['timestamp'])

    base_timestamp = source_records[0]['timestamp'] if source_records else None
    pcap_evidence = _extract_pcap_evidence(cfg['pcap'], use_tcpdump=use_tcpdump)
    pcap_records = _build_pcap_synthetic_records(pcap_evidence, base_timestamp, name)

    all_records = sorted(source_records + pcap_records, key=lambda item: item['timestamp'])

    attacker_ips = [
        item.split('://')[-1].split(':')[0]
        for item in (pcap_evidence.get('ldap_endpoint_samples') or [])
        if '://' in item
    ]

    attack_slice = _select_attack_slice(all_records, attacker_ips=attacker_ips)
    timeline = _to_timeline(attack_slice)

    stage_summary = analyzer.build_stage_summary(timeline)
    mitre_summary = analyzer.build_chain_mitre_summary(timeline)

    response_plan = analyzer.build_chain_response_plan(
        stage_summary=stage_summary,
        severity='critical',
        risk_score=95,
        lateral_movement=('Lateral Movement' in set(stage_summary.get('path') or [])),
        involved_agents=sorted({r['agent_name'] for r in attack_slice if r.get('agent_name') not in (None, '', UNKNOWN)}),
        attacker_ips=[r['src_ip'] for r in attack_slice if r.get('src_ip') not in (None, '', UNKNOWN)],
        dst_ips=[r['dst_ip'] for r in attack_slice if r.get('dst_ip') not in (None, '', UNKNOWN)],
        files=[r['file_path'] for r in attack_slice if r.get('file_path') not in (None, '', UNKNOWN)],
        processes=[r['process'] for r in attack_slice if r.get('process') not in (None, '', UNKNOWN)],
        affected_users=[r['user'] for r in attack_slice if r.get('user') not in (None, '', UNKNOWN)],
    )

    observations = _extract_observations(attack_slice)
    chain = _build_chain_metrics(name, pcap_evidence, stage_summary, observations)
    mitigation = _build_mitigation_metrics(response_plan)

    compression_all = _compression(len(all_records), aggregated_scenarios=1)
    compression_attack = _compression(len(attack_slice), aggregated_scenarios=1)

    return {
        'evaluated_at': _now_iso(),
        'scenario': name,
        'title': cfg['title'],
        'sources': {
            'pcap_zip': str(cfg['pcap']),
            'json_zips': [str(path) for path in cfg['sources']],
            'source_stats': source_stats,
        },
        'record_counts': {
            'all_records': len(all_records),
            'attack_slice': len(attack_slice),
            'pcap_synthetic_records': len(pcap_records),
        },
        'pcap_evidence': pcap_evidence,
        'observations': observations,
        'stage_summary': stage_summary,
        'mitre_summary': mitre_summary,
        'response_plan': response_plan,
        'metrics': {
            'attack_chain_completion': chain,
            'alert_compression': {
                'all_log_view': compression_all,
                'attack_slice_view': compression_attack,
            },
            'automated_mitigation': mitigation,
        },
        'recommended_statement': (
            f"{cfg['title']} 组合下，攻击链还原完整度 {chain.get('completion_rate', 0) * 100:.1f}% ，"
            f"攻击切片压缩率 {compression_attack.get('alert_compression_ratio', 0) * 100:.1f}% ，"
            f"处置决策正确率 {((mitigation.get('decision_level_assessment') or {}).get('decision_accuracy') or 0) * 100:.1f}% 。"
        ),
    }


def _render_scenario_markdown(report: Dict[str, Any]) -> str:
    chain = report['metrics']['attack_chain_completion']
    comp_all = report['metrics']['alert_compression']['all_log_view']
    comp_attack = report['metrics']['alert_compression']['attack_slice_view']
    mitigation = report['metrics']['automated_mitigation']
    decision = mitigation['decision_level_assessment']
    target = mitigation['target_resolution_assessment']

    lines = [
        f"# {report['title']} 组合评测报告",
        '',
        f"- Scenario: `{report['scenario']}`",
        f"- Evaluated at: `{report['evaluated_at']}`",
        '',
        '## 数据源',
        '',
        f"- pcap: `{report['sources']['pcap_zip']}`",
        f"- json: `{report['sources']['json_zips']}`",
        '',
        '## 关键指标',
        '',
        f"- 攻击链还原完整度: `{chain['completion_rate']:.2%}` (`{chain['completed_step_count']}/{chain['step_count']}`)",
        f"- 告警压缩率（全量日志口径）: `{comp_all['alert_compression_ratio']:.2%}`",
        f"- 告警压缩率（攻击切片口径）: `{comp_attack['alert_compression_ratio']:.2%}`",
        f"- 自动化处置决策正确率: `{decision['decision_accuracy']:.2%}`",
        f"- 目标解析率: `{target['target_resolution_rate']:.2%}`",
        '',
        '## 攻击链步骤命中',
        '',
    ]

    for step in chain['steps']:
        lines.append(
            f"- `{step['step_id']}` | 命中=`{step['detected_by_system']}` | {step['label']} | {step['evidence']}"
        )

    pcap = report['pcap_evidence']
    lines.extend([
        '',
        '## PCAP 证据摘要',
        '',
        f"- parser: `{pcap['parser']}`",
        f"- contains_jndi_payload: `{pcap['contains_jndi_payload']}`",
        f"- contains_ldap: `{pcap['contains_ldap']}`",
        f"- contains_serialized_object_markers: `{pcap['contains_serialized_object_markers']}`",
        f"- contains_execution_markers: `{pcap['contains_execution_markers']}`",
        f"- jndi_payload_samples: `{pcap['jndi_payload_samples']}`",
        f"- ldap_endpoint_samples: `{pcap['ldap_endpoint_samples']}`",
        f"- http_request_samples: `{pcap['http_request_samples']}`",
        '',
        '## 推荐答辩表述',
        '',
        f"- {report['recommended_statement']}",
        '',
    ])
    return '\n'.join(lines) + '\n'


def _render_overview_markdown(overview: Dict[str, Any]) -> str:
    lines = [
        '# Log4Shell 多源组合总览报告',
        '',
        f"- Evaluated at: `{overview['evaluated_at']}`",
        '',
        '## 场景汇总',
        '',
    ]

    for scenario in overview['scenarios']:
        lines.extend([
            f"### {scenario['title']}",
            f"- 攻击链还原完整度: `{scenario['attack_chain_completion_rate']:.2%}`",
            f"- 告警压缩率（全量）: `{scenario['alert_compression_all']:.2%}`",
            f"- 告警压缩率（切片）: `{scenario['alert_compression_attack_slice']:.2%}`",
            f"- 处置决策正确率: `{scenario['decision_accuracy']:.2%}`",
            f"- 目标解析率: `{scenario['target_resolution_rate']:.2%}`",
            '',
        ])

    aggregate = overview['aggregate']
    lines.extend([
        '## 聚合均值',
        '',
        f"- 平均攻击链还原完整度: `{aggregate['avg_attack_chain_completion_rate']:.2%}`",
        f"- 平均告警压缩率（全量）: `{aggregate['avg_alert_compression_all']:.2%}`",
        f"- 平均告警压缩率（切片）: `{aggregate['avg_alert_compression_attack_slice']:.2%}`",
        f"- 平均处置决策正确率: `{aggregate['avg_decision_accuracy']:.2%}`",
        f"- 平均目标解析率: `{aggregate['avg_target_resolution_rate']:.2%}`",
        '',
    ])
    return '\n'.join(lines) + '\n'


def _mean(values: Iterable[Optional[float]]) -> float:
    items = [v for v in values if v is not None]
    return sum(items) / len(items) if items else 0.0


def main() -> int:
    parser = argparse.ArgumentParser(description='Evaluate Log4Shell pcap/syslog combinations.')
    parser.add_argument('--scenario', choices=['all'] + sorted(SCENARIOS.keys()), default='all')
    parser.add_argument('--output-dir', default='/opt/ai-validation/results/log4shell-multisource')
    parser.add_argument('--no-tcpdump', action='store_true', help='Skip tcpdump and parse raw pcap bytes only.')
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    selected = sorted(SCENARIOS.keys()) if args.scenario == 'all' else [args.scenario]

    scenario_reports: Dict[str, Dict[str, Any]] = {}
    for scenario in selected:
        report = _evaluate_scenario(scenario, SCENARIOS[scenario], use_tcpdump=not args.no_tcpdump)
        scenario_reports[scenario] = report

        out_json = output_dir / f'combo-{scenario}-report.json'
        out_md = output_dir / f'combo-{scenario}-report.md'
        out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
        out_md.write_text(_render_scenario_markdown(report), encoding='utf-8')

    scenario_rows: List[Dict[str, Any]] = []
    for scenario in selected:
        report = scenario_reports[scenario]
        metrics = report['metrics']
        chain = metrics['attack_chain_completion']
        comp = metrics['alert_compression']
        mitigation = metrics['automated_mitigation']
        row = {
            'scenario': scenario,
            'title': report['title'],
            'attack_chain_completion_rate': chain['completion_rate'],
            'alert_compression_all': comp['all_log_view']['alert_compression_ratio'],
            'alert_compression_attack_slice': comp['attack_slice_view']['alert_compression_ratio'],
            'decision_accuracy': mitigation['decision_level_assessment']['decision_accuracy'],
            'target_resolution_rate': mitigation['target_resolution_assessment']['target_resolution_rate'],
            'report_json': str(output_dir / f'combo-{scenario}-report.json'),
            'report_md': str(output_dir / f'combo-{scenario}-report.md'),
        }
        scenario_rows.append(row)

    overview = {
        'evaluated_at': _now_iso(),
        'scenario_count': len(scenario_rows),
        'scenarios': scenario_rows,
        'aggregate': {
            'avg_attack_chain_completion_rate': _mean(row['attack_chain_completion_rate'] for row in scenario_rows),
            'avg_alert_compression_all': _mean(row['alert_compression_all'] for row in scenario_rows),
            'avg_alert_compression_attack_slice': _mean(row['alert_compression_attack_slice'] for row in scenario_rows),
            'avg_decision_accuracy': _mean(row['decision_accuracy'] for row in scenario_rows),
            'avg_target_resolution_rate': _mean(row['target_resolution_rate'] for row in scenario_rows),
        },
    }

    overview_json = output_dir / 'log4shell_multisource_combo_overview.json'
    overview_md = output_dir / 'log4shell_multisource_combo_overview.md'
    overview_json.write_text(json.dumps(overview, ensure_ascii=False, indent=2), encoding='utf-8')
    overview_md.write_text(_render_overview_markdown(overview), encoding='utf-8')

    print(json.dumps({
        'output_dir': str(output_dir),
        'overview_json': str(overview_json),
        'overview_md': str(overview_md),
        'scenarios': scenario_rows,
        'aggregate': overview['aggregate'],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
