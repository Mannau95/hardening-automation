"""
Module de durcissement des services
"""

import subprocess
import logging
from typing import List

logger = logging.getLogger(__name__)

def scan() -> List[str]:
    """
    Scan les services vulnérables
    """
    vulnerabilities = []
    
    # Services à désactiver
    services_to_disable = [
        'telnet', 'rsh', 'rlogin', 'rexec', 'nfs', 'ftp',
        'tftp', 'vsftpd', 'snmp', 'ypserv', 'rpcbind'
    ]
    
    for service in services_to_disable:
        try:
            result = subprocess.run(
                ['systemctl', 'is-active', service],
                capture_output=True,
                text=True,
                check=False
            )
            if result.returncode == 0:
                vulnerabilities.append(f"Service vulnérable actif: {service}")
        except Exception:
            continue
    
    return vulnerabilities

def apply_hardening(hardening_system):
    """
    Désactive les services inutiles
    """
    logger.info("Durcissement des services...")
    
    services_to_disable = [
        'telnet', 'rsh', 'rlogin', 'rexec', 'nfs-server',
        'ftp', 'tftp', 'vsftpd', 'snmpd', 'ypserv', 'rpcbind'
    ]
    
    services_to_enable = [
        'ssh', 'ufw', 'auditd', 'rsyslog'
    ]
    
    actions = []
    
    # Désactivation des services vulnérables
    for service in services_to_disable:
        # Vérifier si le service existe
        returncode, stdout, stderr = hardening_system._execute_command(
            ['systemctl', 'list-unit-files', f'{service}.service'],
            sudo=True
        )
        
        if 'unit-file' in stdout or 'Loaded:' in stdout:
            # Arrêter le service
            hardening_system._execute_command(
                ['systemctl', 'stop', service],
                sudo=True
            )
            
            # Désactiver le service
            hardening_system._execute_command(
                ['systemctl', 'disable', service],
                sudo=True
            )
            
            # Masquer le service
            hardening_system._execute_command(
                ['systemctl', 'mask', service],
                sudo=True
            )
            
            actions.append(f"Service désactivé: {service}")
    
    # Activation des services essentiels
    for service in services_to_enable:
        hardening_system._execute_command(
            ['systemctl', 'enable', service],
            sudo=True
        )
        
        hardening_system._execute_command(
            ['systemctl', 'start', service],
            sudo=True
        )
        
        actions.append(f"Service activé: {service}")
    
    if actions:
        hardening_system.report_data['actions'].extend(actions)
    
    logger.info("Durcissement des services appliqué")