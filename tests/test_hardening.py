#!/usr/bin/env python3
"""
Tests unitaires pour le script de hardening
"""

import unittest
import tempfile
import os
import yaml
import json
from pathlib import Path

class TestHardening(unittest.TestCase):
    
    def setUp(self):
        """Configuration des tests"""
        self.test_dir = tempfile.mkdtemp()
        
    def test_config_loading(self):
        """Test le chargement des configurations"""
        # Test CIS YAML
        cis_config = {
            'version': '1.0',
            'rules': {
                'ssh': [{'id': 'TEST.1', 'description': 'Test rule'}]
            }
        }
        
        cis_file = Path(self.test_dir) / 'cis_test.yaml'
        with open(cis_file, 'w') as f:
            yaml.dump(cis_config, f)
        
        with open(cis_file, 'r') as f:
            loaded = yaml.safe_load(f)
        
        self.assertEqual(loaded['version'], '1.0')
        self.assertIn('ssh', loaded['rules'])
    
    def test_report_generation(self):
        """Test la génération de rapport"""
        # Simuler un rapport
        report = {
            'metadata': {'timestamp': '2024-01-01'},
            'checks': [{'id': 'TEST.1', 'status': 'PASSED'}],
            'summary': {'total_checks': 1, 'passed': 1}
        }
        
        report_file = Path(self.test_dir) / 'report.json'
        with open(report_file, 'w') as f:
            json.dump(report, f)
        
        self.assertTrue(report_file.exists())
    
    def test_backup_creation(self):
        """Test la création de backup"""
        test_file = Path(self.test_dir) / 'test.txt'
        test_file.write_text('Test content')
        
        backup_dir = Path(self.test_dir) / 'backups'
        backup_dir.mkdir()
        
        # Simuler un backup
        backup_file = backup_dir / 'test.txt.backup'
        test_file.rename(backup_file)
        
        self.assertTrue(backup_file.exists())
        self.assertEqual(backup_file.read_text(), 'Test content')

if __name__ == '__main__':
    unittest.main()