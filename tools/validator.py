#!/usr/bin/env python3
"""
Sigma Rule Validator
Validates Sigma rules against the specification
"""

import argparse
import yaml
import json
import os
import sys
from pathlib import Path
from typing import Dict, Any, List, Tuple
import uuid


REQUIRED_FIELDS = ['title', 'id', 'status', 'description', 'author', 'date', 
                   'logsource', 'detection', 'condition', 'falsepositives', 'level']

VALID_STATUSES = ['experimental', 'test', 'stable', 'deprecated']
VALID_LEVELS = ['informational', 'low', 'medium', 'high', 'critical']
VALID_LOGSOURCE_FIELDS = ['category', 'product', 'service']


class SigmaValidator:
    """Validates Sigma rules against specification."""
    
    def __init__(self):
        self.errors = []
        self.warnings = []
    
    def validate_file(self, file_path: str) -> Tuple[bool, List[str], List[str]]:
        """Validate a single Sigma rule file."""
        self.errors = []
        self.warnings = []
        
        try:
            with open(file_path, 'r') as f:
                rule = yaml.safe_load(f)
        except yaml.YAMLError as e:
            self.errors.append(f"YAML parsing error: {e}")
            return False, self.errors, self.warnings
        
        if not isinstance(rule, dict):
            self.errors.append("Rule must be a dictionary")
            return False, self.errors, self.warnings
        
        # Validate required fields
        for field in REQUIRED_FIELDS:
            if field not in rule:
                self.errors.append(f"Missing required field: {field}")
        
        # Validate ID format (UUID)
        if 'id' in rule:
            try:
                uuid.UUID(str(rule['id']))
            except ValueError:
                self.errors.append(f"Invalid UUID format: {rule['id']}")
        
        # Validate status
        if 'status' in rule and rule['status'] not in VALID_STATUSES:
            self.errors.append(f"Invalid status: {rule['status']}. Must be one of: {VALID_STATUSES}")
        
        # Validate level
        if 'level' in rule and rule['level'] not in VALID_LEVELS:
            self.errors.append(f"Invalid level: {rule['level']}. Must be one of: {VALID_LEVELS}")
        
        # Validate logsource
        if 'logsource' in rule:
            logsource = rule['logsource']
            if not isinstance(logsource, dict):
                self.errors.append("logsource must be a dictionary")
            else:
                has_required = any(f in logsource for f in ['category', 'product'])
                if not has_required:
                    self.errors.append("logsource must have at least 'category' or 'product'")
        
        # Validate detection
        if 'detection' in rule:
            detection = rule['detection']
            if not isinstance(detection, dict):
                self.errors.append("detection must be a dictionary")
            elif 'condition' not in detection:
                self.errors.append("detection must have a 'condition' key")
        
        # Validate date format
        if 'date' in rule:
            try:
                from datetime import datetime
                datetime.strptime(str(rule['date']), '%Y/%m/%d')
            except ValueError:
                self.warnings.append(f"Date format should be YYYY/MM/DD: {rule['date']}")
        
        # Check for deprecated rules
        if rule.get('status') == 'deprecated':
            self.warnings.append("Rule is marked as deprecated")
        
        is_valid = len(self.errors) == 0
        return is_valid, self.errors, self.warnings
    
    def validate_directory(self, dir_path: str) -> Tuple[int, int, int]:
        """Validate all rules in a directory."""
        valid_count = 0
        invalid_count = 0
        warning_count = 0
        
        for root, dirs, files in os.walk(dir_path):
            for file in files:
                if file.endswith(('.yaml', '.yml')):
                    file_path = os.path.join(root, file)
                    is_valid, errors, warnings = self.validate_file(file_path)
                    
                    if is_valid:
                        valid_count += 1
                        print(f"✓ {file_path}")
                    else:
                        invalid_count += 1
                        print(f"✗ {file_path}")
                        for error in errors:
                            print(f"  Error: {error}")
                    
                    warning_count += len(warnings)
                    for warning in warnings:
                        print(f"  Warning: {warning}")
        
        return valid_count, invalid_count, warning_count


def main():
    parser = argparse.ArgumentParser(description='Validate Sigma rules')
    parser.add_argument('--rules', '-r', required=True, help='Path to rules directory or file')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')
    parser.add_argument('--json', '-j', action='store_true', help='Output as JSON')
    
    args = parser.parse_args()
    
    validator = SigmaValidator()
    
    path = Path(args.rules)
    
    if path.is_file():
        is_valid, errors, warnings = validator.validate_file(str(path))
        
        if args.json:
            result = {
                'file': str(path),
                'valid': is_valid,
                'errors': errors,
                'warnings': warnings
            }
            print(json.dumps(result, indent=2))
        else:
            if is_valid:
                print(f"✓ {path} is valid")
            else:
                print(f"✗ {path} is invalid")
                for error in errors:
                    print(f"  Error: {error}")
            for warning in warnings:
                print(f"  Warning: {warning}")
        
        sys.exit(0 if is_valid else 1)
    
    elif path.is_dir():
        valid, invalid, warnings = validator.validate_directory(str(path))
        
        if args.json:
            result = {
                'directory': str(path),
                'valid': valid,
                'invalid': invalid,
                'warnings': warnings
            }
            print(json.dumps(result, indent=2))
        else:
            print(f"\n{'='*50}")
            print(f"Validation Results:")
            print(f"  Valid rules: {valid}")
            print(f"  Invalid rules: {invalid}")
            print(f"  Total warnings: {warnings}")
            print(f"{'='*50}")
        
        sys.exit(0 if invalid == 0 else 1)
    
    else:
        print(f"Error: {path} does not exist")
        sys.exit(1)


if __name__ == '__main__':
    main()
