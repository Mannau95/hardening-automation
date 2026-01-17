#!/usr/bin/env python3
"""
Module de configuration de l'audit système
"""

import subprocess
import os

class AuditHardening:
    def __init__(self, hardening_manager):
        self.manager = hardening_manager
    
    def run_checks(self):
        """Exécute toutes les vérifications audit"""
        checks = [
            (self.check_auditd_status, self.remediate_auditd_status),
            (self.check_syslog_forwarding, self.remediate_syslog_forwarding),
            (self.check_log_rotation, self.remediate_log_rotation)
        ]
        
        for i, (check_func, remediate_func) in enumerate(checks, 1):
            self.manager.run_check(
                check_id=f"AUDIT.{i}",
                description=check_func.__doc__,
                check_func=check_func,
                remediate_func=remediate_func,
                severity='medium'
            )
    
    def check_auditd_status(self):
        """Vérifie si auditd est actif"""
        try:
            result = subprocess.run(
                ['systemctl', 'is-active', 'auditd'],
                capture_output=True,
                text=True,
                check=False
            )
            
            if result.stdout.strip() == 'active':
                return 'PASSED', "Auditd actif"
            else:
                return 'FAILED', "Auditd inactif"
        except Exception as e:
            return 'ERROR', f"Erreur de vérification: {str(e)}"
    
    def remediate_auditd_status(self):
        """Installe et active auditd"""
        try:
            # Installer auditd
            subprocess.run(['apt', 'install', '-y', 'auditd'], check=True)
            
            # Activer le service
            subprocess.run(['systemctl', 'enable', '--now', 'auditd'], check=True)
            
            return {'success': True, 'message': 'Auditd installé et activé'}
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    def check_syslog_forwarding(self):
        """Vérifie la configuration syslog"""
        try:
            syslog_conf = '/etc/rsyslog.conf'
            if os.path.exists(syslog_conf):
                with open(syslog_conf, 'r') as f:
                    content = f.read()
                    
                    if '*.* @' in content:
                        return 'PASSED', "Forwarding syslog configuré"
            
            return 'WARNING', "Forwarding syslog non configuré"
        except Exception as e:
            return 'ERROR', f"Erreur de vérification: {str(e)}"
    
    def remediate_syslog_forwarding(self):
        """Configure le forwarding syslog"""
        try:
            syslog_line = "*.* @logs.example.com:514"
            
            with open('/etc/rsyslog.conf', 'a') as f:
                f.write(f"\n# Forward logs to central server\n")
                f.write(f"{syslog_line}\n")
            
            subprocess.run(['systemctl', 'restart', 'rsyslog'], check=True)
            
            return {'success': True, 'message': 'Forwarding syslog configuré'}
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    def check_log_rotation(self):
        """Vérifie la rotation des logs"""
        try:
            logrotate_conf = '/etc/logrotate.conf'
            if os.path.exists(logrotate_conf):
                with open(logrotate_conf, 'r') as f:
                    content = f.read()
                    
                    if 'rotate 52' in content:
                        return 'PASSED', "Rotation des logs configurée"
            
            return 'WARNING', "Rotation des logs non optimisée"
        except Exception as e:
            return 'ERROR', f"Erreur de vérification: {str(e)}"
    
    def remediate_log_rotation(self):
        """Configure la rotation des logs"""
        try:
            config = """
# Conserver les logs pendant 1 an (52 semaines)
rotate 52

# Compresser les logs archivés
compress

# Créer de nouveaux fichiers log après rotation
create

# Inclure les configurations spécifiques
include /etc/logrotate.d
"""
            
            with open('/etc/logrotate.conf', 'w') as f:
                f.write(config)
            
            return {'success': True, 'message': 'Rotation des logs configurée'}
        except Exception as e:
            return {'success': False, 'message': str(e)}