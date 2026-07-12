#!/usr/bin/env python3
"""
Sigma Rule Converter
Converts Sigma rules to various SIEM formats
"""

import argparse
import yaml
import json
import os
import sys
from pathlib import Path
from typing import Dict, Any, List


class SigmaConverter:
    """Converts Sigma rules to various SIEM formats."""
    
    def __init__(self):
        self.converters = {
            'splunk': self._convert_to_splunk,
            'elastic': self._convert_to_elastic,
            'qradar': self._convert_to_qradar,
            'sentinel': self._convert_to_sentinel
        }
    
    def convert_file(self, file_path: str, output_format: str) -> Dict[str, Any]:
        """Convert a single Sigma rule file."""
        with open(file_path, 'r') as f:
            rule = yaml.safe_load(f)
        
        converter = self.converters.get(output_format)
        if not converter:
            raise ValueError(f"Unsupported format: {output_format}")
        
        return converter(rule)
    
    def _convert_to_splunk(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        """Convert rule to Splunk query."""
        logsource = rule.get('logsource', {})
        detection = rule.get('detection', {})
        
        # Build SPL query
        index = self._get_splunk_index(logsource)
        sourcetype = self._get_splunk_sourcetype(logsource)
        
        conditions = []
        for key, value in detection.items():
            if key == 'condition':
                continue
            if isinstance(value, dict):
                for field, pattern in value.items():
                    if isinstance(pattern, list):
                        values = ' OR '.join([f'"{p}"' for p in pattern])
                        conditions.append(f'{field}=({values})')
                    else:
                        conditions.append(f'{field}="{pattern}"')
        
        where_clause = ' AND '.join(conditions) if conditions else '*'
        
        spl_query = f'index={index} sourcetype={sourcetype} {where_clause}'
        
        return {
            'title': rule.get('title', ''),
            'id': rule.get('id', ''),
            'splunk_query': spl_query,
            'description': rule.get('description', ''),
            'level': rule.get('level', ''),
            'tags': rule.get('tags', [])
        }
    
    def _get_splunk_index(self, logsource: Dict[str, str]) -> str:
        """Map logsource to Splunk index."""
        product = logsource.get('product', '').lower()
        category = logsource.get('category', '').lower()
        
        if 'windows' in product:
            return 'windows'
        elif 'linux' in product:
            return 'linux'
        elif 'aws' in product or 'cloud' in category:
            return 'aws'
        else:
            return 'main'
    
    def _get_splunk_sourcetype(self, logsource: Dict[str, str]) -> str:
        """Map logsource to Splunk sourcetype."""
        product = logsource.get('product', '').lower()
        service = logsource.get('service', '').lower()
        
        if 'windows' in product:
            if 'sysmon' in service:
                return 'XmlWinEventLog:Microsoft-Windows-Sysmon/Operational'
            elif 'powershell' in service:
                return 'WinEventLog:Microsoft-Windows-PowerShell/Operational'
            else:
                return 'WinEventLog:Security'
        elif 'linux' in product:
            return 'linux_secure'
        else:
            return 'unknown'
    
    def _convert_to_elastic(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        """Convert rule to Elastic query."""
        detection = rule.get('detection', {})
        
        # Build Elasticsearch query
        conditions = []
        for key, value in detection.items():
            if key == 'condition':
                continue
            if isinstance(value, dict):
                for field, pattern in value.items():
                    if isinstance(pattern, list):
                        terms = [{'term': {field: p}} for p in pattern]
                        conditions.append({'bool': {'should': terms}})
                    else:
                        conditions.append({'term': {field: pattern}})
        
        if len(conditions) == 1:
            query = conditions[0]
        elif len(conditions) > 1:
            query = {'bool': {'must': conditions}}
        else:
            query = {'match_all': {}}
        
        return {
            'title': rule.get('title', ''),
            'id': rule.get('id', ''),
            'elasticsearch_query': json.dumps({'query': query}, indent=2),
            'description': rule.get('description', ''),
            'level': rule.get('level', ''),
            'tags': rule.get('tags', []),
            'index_pattern': self._get_elastic_index(rule.get('logsource', {}))
        }
    
    def _get_elastic_index(self, logsource: Dict[str, str]) -> str:
        """Get Elasticsearch index pattern."""
        product = logsource.get('product', '').lower()
        
        if 'windows' in product:
            return 'winlogbeat-*'
        elif 'linux' in product:
            return 'auditbeat-*'
        elif 'aws' in product:
            return 'cloudtrail-*'
        else:
            return 'filebeat-*'
    
    def _convert_to_qradar(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        """Convert rule to QRadar AQL."""
        logsource = rule.get('logsource', {})
        detection = rule.get('detection', {})
        
        # Build AQL query
        conditions = []
        for key, value in detection.items():
            if key == 'condition':
                continue
            if isinstance(value, dict):
                for field, pattern in value.items():
                    if isinstance(pattern, list):
                        values = ', '.join([f"'{p}'" for p in pattern])
                        conditions.append(f"{field} IN ({values})")
                    else:
                        conditions.append(f"{field} = '{pattern}'")
        
        where_clause = ' AND '.join(conditions) if conditions else '1=1'
        
        aql_query = f"SELECT * FROM events WHERE {where_clause}"
        
        return {
            'title': rule.get('title', ''),
            'id': rule.get('id', ''),
            'qradar_query': aql_query,
            'description': rule.get('description', ''),
            'level': rule.get('level', ''),
            'tags': rule.get('tags', [])
        }
    
    def _convert_to_sentinel(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        """Convert rule to Microsoft Sentinel KQL."""
        detection = rule.get('detection', {})
        
        # Build KQL query
        conditions = []
        for key, value in detection.items():
            if key == 'condition':
                continue
            if isinstance(value, dict):
                for field, pattern in value.items():
                    if isinstance(pattern, list):
                        values = ', '.join([f"'{p}'" for p in pattern])
                        conditions.append(f"{field} in ({values})")
                    else:
                        conditions.append(f"{field} == '{pattern}'")
        
        where_clause = ' and '.join(conditions) if conditions else 'true'
        
        kql_query = f"SecurityEvent | where {where_clause}"
        
        return {
            'title': rule.get('title', ''),
            'id': rule.get('id', ''),
            'sentinel_query': kql_query,
            'description': rule.get('description', ''),
            'level': rule.get('level', ''),
            'tags': rule.get('tags', [])
        }
    
    def convert_directory(self, dir_path: str, output_format: str, output_dir: str) -> int:
        """Convert all rules in a directory."""
        converted_count = 0
        
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)
        
        for root, dirs, files in os.walk(dir_path):
            for file in files:
                if file.endswith(('.yaml', '.yml')):
                    file_path = os.path.join(root, file)
                    
                    try:
                        result = self.convert_file(file_path, output_format)
                        
                        # Save converted rule
                        output_file = output_path / f"{Path(file).stem}_{output_format}.json"
                        with open(output_file, 'w') as f:
                            json.dump(result, f, indent=2)
                        
                        converted_count += 1
                        print(f"✓ Converted: {file}")
                        
                    except Exception as e:
                        print(f"✗ Error converting {file}: {e}")
        
        return converted_count


def main():
    parser = argparse.ArgumentParser(description='Convert Sigma rules to SIEM formats')
    parser.add_argument('--rules', '-r', required=True, help='Path to rules directory')
    parser.add_argument('--format', '-f', required=True, 
                       choices=['splunk', 'elastic', 'qradar', 'sentinel'],
                       help='Output format')
    parser.add_argument('--output', '-o', required=True, help='Output directory')
    
    args = parser.parse_args()
    
    converter = SigmaConverter()
    
    count = converter.convert_directory(args.rules, args.format, args.output)
    
    print(f"\n{'='*50}")
    print(f"Conversion Results:")
    print(f"  Format: {args.format}")
    print(f"  Converted: {count} rules")
    print(f"  Output: {args.output}")
    print(f"{'='*50}")


if __name__ == '__main__':
    main()
