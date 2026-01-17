#!/usr/bin/env python3
"""
Module de durcissement firewall - Support UFW, iptables, nftables
"""

import os
import re
import json
import logging
import subprocess
from typing import Dict, List, Tuple, Optional
from pathlib import Path

logger = logging.getLogger(__name__)

class FirewallManager:
    """Gestionnaire de firewall multi-plateforme"""
    
    def __init__(self, config_path: str = "config/custom_rules.json"):
        self.config_path = config_path
        self.firewall_type = self.detect_firewall()
        self.config = self.load_config()
        logger.info(f"Firewall détecté: {self.firewall_type}")
    
    def detect_firewall(self) -> str:
        """Détecte le type de firewall installé"""
        try:
            # Vérifier UFW
            result = subprocess.run(['which', 'ufw'], capture_output=True, text=True)
            if result.returncode == 0:
                return 'ufw'
            
            # Vérifier firewalld
            result = subprocess.run(['which', 'firewall-cmd'], capture_output=True, text=True)
            if result.returncode == 0:
                return 'firewalld'
            
            # Vérifier nftables
            result = subprocess.run(['which', 'nft'], capture_output=True, text=True)
            if result.returncode == 0:
                return 'nftables'
            
            # Vérifier iptables
            result = subprocess.run(['which', 'iptables'], capture_output=True, text=True)
            if result.returncode == 0:
                return 'iptables'
            
            return 'none'
            
        except Exception as e:
            logger.error(f"Erreur détection firewall: {e}")
            return 'unknown'
    
    def load_config(self) -> Dict:
        """Charge la configuration depuis le fichier JSON"""
        default_config = {
            'firewall': {
                'default_policy': 'deny',
                'allowed_ports': {
                    'tcp': [22, 80, 443],
                    'udp': [53, 123]
                },
                'allowed_ips': [],
                'enable_logging': True,
                'log_level': 'info',
                'rate_limiting': {
                    'enabled': True,
                    'ssh_max_attempts': 5,
                    'ssh_time_window': 60
                }
            }
        }
        
        try:
            if os.path.exists(self.config_path):
                with open(self.config_path, 'r') as f:
                    config = json.load(f)
                    # Fusion avec la config par défaut
                    if 'firewall' in config:
                        default_config['firewall'].update(config['firewall'])
            return default_config
        except Exception as e:
            logger.error(f"Erreur chargement config firewall: {e}")
            return default_config
    
    def scan(self) -> List[str]:
        """Scan les vulnérabilités du firewall"""
        vulnerabilities = []
        
        # Vérifier si un firewall est actif
        if self.firewall_type == 'none':
            vulnerabilities.append("Aucun firewall détecté")
            return vulnerabilities
        
        # Vérifications spécifiques selon le firewall
        if self.firewall_type == 'ufw':
            vulns = self.scan_ufw()
            vulnerabilities.extend(vulns)
        elif self.firewall_type == 'iptables':
            vulns = self.scan_iptables()
            vulnerabilities.extend(vulns)
        elif self.firewall_type == 'firewalld':
            vulns = self.scan_firewalld()
            vulnerabilities.extend(vulns)
        elif self.firewall_type == 'nftables':
            vulns = self.scan_nftables()
            vulnerabilities.extend(vulns)
        
        # Vérifications communes
        vulns = self.scan_common()
        vulnerabilities.extend(vulns)
        
        return vulnerabilities
    
    def scan_ufw(self) -> List[str]:
        """Scan spécifique UFW"""
        vulnerabilities = []
        
        try:
            # Vérifier le statut UFW
            result = subprocess.run(
                ['ufw', 'status', 'verbose'],
                capture_output=True,
                text=True,
                check=False
            )
            
            output = result.stdout
            
            # Vérifier si UFW est actif
            if 'Status: inactive' in output:
                vulnerabilities.append("UFW est inactif")
            
            # Vérifier la politique par défaut
            if 'Default: deny (incoming)' not in output:
                vulnerabilities.append("Politique par défaut entrante trop permissive")
            
            if 'Default: allow (outgoing)' not in output:
                vulnerabilities.append("Politique par défaut sortante trop restrictive")
            
            # Vérifier les règles spécifiques
            lines = output.split('\n')
            has_ssh_rule = False
            has_http_rule = False
            has_https_rule = False
            
            for line in lines:
                if '22/tcp' in line and 'ALLOW' in line:
                    has_ssh_rule = True
                if '80/tcp' in line and 'ALLOW' in line:
                    has_http_rule = True
                if '443/tcp' in line and 'ALLOW' in line:
                    has_https_rule = True
            
            if not has_ssh_rule:
                vulnerabilities.append("Règle SSH manquante")
            if not has_http_rule:
                vulnerabilities.append("Règle HTTP manquante")
            if not has_https_rule:
                vulnerabilities.append("Règle HTTPS manquante")
            
            # Vérifier le logging
            if 'Logging: on' not in output:
                vulnerabilities.append("Logging désactivé")
                
        except Exception as e:
            logger.error(f"Erreur scan UFW: {e}")
            vulnerabilities.append(f"Erreur scan UFW: {e}")
        
        return vulnerabilities
    
    def scan_iptables(self) -> List[str]:
        """Scan spécifique iptables"""
        vulnerabilities = []
        
        try:
            # Vérifier les règles INPUT
            result = subprocess.run(
                ['iptables', '-L', 'INPUT', '-n', '-v'],
                capture_output=True,
                text=True,
                check=False
            )
            
            output = result.stdout
            
            # Vérifier la politique par défaut
            result_policy = subprocess.run(
                ['iptables', '-L', 'INPUT', '-n'],
                capture_output=True,
                text=True,
                check=False
            )
            
            if 'policy DROP' not in result_policy.stdout:
                vulnerabilities.append("Politique INPUT n'est pas DROP")
            
            # Vérifier les règles essentielles
            lines = output.split('\n')
            has_ssh_rule = False
            has_established_rule = False
            
            for line in lines:
                if 'dpt:22' in line and 'ACCEPT' in line:
                    has_ssh_rule = True
                if 'state RELATED,ESTABLISHED' in line and 'ACCEPT' in line:
                    has_established_rule = True
            
            if not has_ssh_rule:
                vulnerabilities.append("Règle SSH manquante dans iptables")
            if not has_established_rule:
                vulnerabilities.append("Règle pour connexions établies manquante")
                
        except Exception as e:
            logger.error(f"Erreur scan iptables: {e}")
            vulnerabilities.append(f"Erreur scan iptables: {e}")
        
        return vulnerabilities
    
    def scan_firewalld(self) -> List[str]:
        """Scan spécifique firewalld"""
        vulnerabilities = []
        
        try:
            # Vérifier si firewalld est actif
            result = subprocess.run(
                ['firewall-cmd', '--state'],
                capture_output=True,
                text=True,
                check=False
            )
            
            if 'running' not in result.stdout:
                vulnerabilities.append("Firewalld n'est pas actif")
            
            # Vérifier les zones
            result_zones = subprocess.run(
                ['firewall-cmd', '--list-all-zones'],
                capture_output=True,
                text=True,
                check=False
            )
            
            # Vérifier les services dans la zone par défaut
            result_services = subprocess.run(
                ['firewall-cmd', '--list-services'],
                capture_output=True,
                text=True,
                check=False
            )
            
            services = result_services.stdout.strip().split()
            
            if 'ssh' not in services:
                vulnerabilities.append("Service SSH non autorisé dans firewalld")
            if 'http' not in services:
                vulnerabilities.append("Service HTTP non autorisé")
            if 'https' not in services:
                vulnerabilities.append("Service HTTPS non autorisé")
                
        except Exception as e:
            logger.error(f"Erreur scan firewalld: {e}")
            vulnerabilities.append(f"Erreur scan firewalld: {e}")
        
        return vulnerabilities
    
    def scan_nftables(self) -> List[str]:
        """Scan spécifique nftables"""
        vulnerabilities = []
        
        try:
            # Vérifier les règles nftables
            result = subprocess.run(
                ['nft', 'list', 'ruleset'],
                capture_output=True,
                text=True,
                check=False
            )
            
            output = result.stdout
            
            # Vérifications basiques
            if 'drop' not in output.lower():
                vulnerabilities.append("Règle DROP manquante dans nftables")
            
            if 'tcp dport 22 accept' not in output:
                vulnerabilities.append("Règle SSH manquante dans nftables")
                
        except Exception as e:
            logger.error(f"Erreur scan nftables: {e}")
            vulnerabilities.append(f"Erreur scan nftables: {e}")
        
        return vulnerabilities
    
    def scan_common(self) -> List[str]:
        """Vérifications communes à tous les firewalls"""
        vulnerabilities = []
        
        try:
            # Vérifier les ports ouverts avec netstat/ss
            result = subprocess.run(
                ['ss', '-tuln'],
                capture_output=True,
                text=True,
                check=False
            )
            
            output = result.stdout
            lines = output.split('\n')[1:]  # Skip header
            
            dangerous_ports = {
                '23': 'Telnet (non sécurisé)',
                '21': 'FTP (non sécurisé)',
                '69': 'TFTP',
                '111': 'RPCbind',
                '2049': 'NFS',
                '6000-6007': 'X11',
                '137-139': 'NetBIOS',
                '445': 'SMB',
            }
            
            for line in lines:
                if 'LISTEN' in line:
                    for port, description in dangerous_ports.items():
                        if '-' in port:
                            # Gestion des plages de ports
                            start, end = map(int, port.split('-'))
                            # Extraction du port de la ligne
                            match = re.search(r':(\d+)\s', line)
                            if match:
                                line_port = int(match.group(1))
                                if start <= line_port <= end:
                                    vulnerabilities.append(f"Port dangereux ouvert: {description} (port {line_port})")
                        else:
                            if f':{port} ' in line:
                                vulnerabilities.append(f"Port dangereux ouvert: {description} (port {port})")
            
            # Vérifier les connexions entrantes suspectes
            result_connections = subprocess.run(
                ['ss', '-tn', 'state', 'established'],
                capture_output=True,
                text=True,
                check=False
            )
            
            # Ici, vous pourriez ajouter des vérifications spécifiques
            
        except Exception as e:
            logger.error(f"Erreur scan commun: {e}")
        
        return vulnerabilities
    
    def apply_hardening(self, hardening_system):
        """Applique le durcissement du firewall"""
        logger.info(f"Application du durcissement firewall ({self.firewall_type})...")
        
        actions = []
        
        if self.firewall_type == 'ufw':
            actions = self.apply_ufw_hardening(hardening_system)
        elif self.firewall_type == 'iptables':
            actions = self.apply_iptables_hardening(hardening_system)
        elif self.firewall_type == 'firewalld':
            actions = self.apply_firewalld_hardening(hardening_system)
        elif self.firewall_type == 'nftables':
            actions = self.apply_nftables_hardening(hardening_system)
        elif self.firewall_type == 'none':
            actions = self.install_and_configure_firewall(hardening_system)
        
        # Appliquer les règles communes
        common_actions = self.apply_common_hardening(hardening_system)
        actions.extend(common_actions)
        
        # Enregistrer les actions
        if actions:
            hardening_system.report_data['actions'].extend(actions)
        
        logger.info("Durcissement firewall appliqué")
    
    def apply_ufw_hardening(self, hardening_system) -> List[str]:
        """Applique le durcissement UFW"""
        actions = []
        
        try:
            # Sauvegarde de la configuration actuelle
            backup_cmd = ['cp', '/etc/ufw/ufw.conf', '/etc/ufw/ufw.conf.backup']
            hardening_system._execute_command(backup_cmd, sudo=True)
            
            # Réinitialiser UFW
            reset_cmd = ['ufw', '--force', 'reset']
            hardening_system._execute_command(reset_cmd, sudo=True)
            
            # Définir les politiques par défaut
            default_in_cmd = ['ufw', 'default', 'deny', 'incoming']
            hardening_system._execute_command(default_in_cmd, sudo=True)
            actions.append("Politique par défaut entrante: DENY")
            
            default_out_cmd = ['ufw', 'default', 'allow', 'outgoing']
            hardening_system._execute_command(default_out_cmd, sudo=True)
            actions.append("Politique par défaut sortante: ALLOW")
            
            # Activer le logging
            logging_cmd = ['ufw', 'logging', 'on']
            hardening_system._execute_command(logging_cmd, sudo=True)
            actions.append("Logging activé")
            
            # Ajouter les règles autorisées
            allowed_ports = self.config['firewall']['allowed_ports']
            
            # Ports TCP
            for port in allowed_ports.get('tcp', []):
                if port == 22:
                    cmd = ['ufw', 'allow', 'ssh']
                elif port == 80:
                    cmd = ['ufw', 'allow', 'http']
                elif port == 443:
                    cmd = ['ufw', 'allow', 'https']
                else:
                    cmd = ['ufw', 'allow', f'{port}/tcp']
                
                hardening_system._execute_command(cmd, sudo=True)
                actions.append(f"Port autorisé: {port}/tcp")
            
            # Ports UDP
            for port in allowed_ports.get('udp', []):
                cmd = ['ufw', 'allow', f'{port}/udp']
                hardening_system._execute_command(cmd, sudo=True)
                actions.append(f"Port autorisé: {port}/udp")
            
            # Activer UFW
            enable_cmd = ['ufw', '--force', 'enable']
            returncode, stdout, stderr = hardening_system._execute_command(enable_cmd, sudo=True)
            
            if returncode == 0:
                actions.append("UFW activé avec succès")
            else:
                actions.append(f"Erreur activation UFW: {stderr}")
            
            # Configurer le rate limiting pour SSH
            if self.config['firewall']['rate_limiting']['enabled']:
                ssh_limit_cmd = [
                    'ufw', 'limit', 'ssh'
                ]
                hardening_system._execute_command(ssh_limit_cmd, sudo=True)
                actions.append("Rate limiting SSH activé")
            
        except Exception as e:
            logger.error(f"Erreur durcissement UFW: {e}")
            actions.append(f"Erreur durcissement UFW: {e}")
        
        return actions
    
    def apply_iptables_hardening(self, hardening_system) -> List[str]:
        """Applique le durcissement iptables"""
        actions = []
        
        try:
            # Sauvegarde des règles actuelles
            backup_cmd = ['iptables-save', '>', '/etc/iptables/iptables.rules.backup']
            hardening_system._execute_command(['sh', '-c', ' '.join(backup_cmd)], sudo=True)
            
            # Script de durcissement iptables
            iptables_script = """#!/bin/bash
# Réinitialiser les règles
iptables -F
iptables -X
iptables -Z

# Politiques par défaut
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

# Autoriser le loopback
iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

# Autoriser les connexions établies
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Autoriser le ping (ICMP)
iptables -A INPUT -p icmp --icmp-type echo-request -j ACCEPT

# Autoriser les ports spécifiques
"""
            
            # Ajouter les règles pour les ports autorisés
            allowed_ports = self.config['firewall']['allowed_ports']
            
            for port in allowed_ports.get('tcp', []):
                iptables_script += f"iptables -A INPUT -p tcp --dport {port} -j ACCEPT\n"
            
            for port in allowed_ports.get('udp', []):
                iptables_script += f"iptables -A INPUT -p udp --dport {port} -j ACCEPT\n"
            
            # Protection contre les scans et attaques
            iptables_script += """
# Protection contre les scans de ports
iptables -N port-scan
iptables -A port-scan -p tcp --tcp-flags SYN,ACK,FIN,RST RST -m limit --limit 1/s -j RETURN
iptables -A port-scan -j DROP

# Protection SYN flood
iptables -N syn-flood
iptables -A syn-flood -m limit --limit 1/s --limit-burst 3 -j RETURN
iptables -A syn-flood -j DROP
iptables -A INPUT -p tcp --syn -j syn-flood

# Rate limiting pour SSH
iptables -A INPUT -p tcp --dport 22 -m state --state NEW -m recent --set
iptables -A INPUT -p tcp --dport 22 -m state --state NEW -m recent --update --seconds 60 --hitcount 5 -j DROP

# Logging des paquets rejetés
iptables -A INPUT -j LOG --log-prefix "IPTABLES-DROPPED: " --log-level 4
"""
            
            # Écrire et exécuter le script
            script_path = '/tmp/iptables_hardening.sh'
            with open(script_path, 'w') as f:
                f.write(iptables_script)
            
            os.chmod(script_path, 0o700)
            
            exec_cmd = ['bash', script_path]
            returncode, stdout, stderr = hardening_system._execute_command(exec_cmd, sudo=True)
            
            if returncode == 0:
                actions.append("Règles iptables appliquées")
                
                # Sauvegarder les règles
                save_cmd = ['iptables-save', '>', '/etc/iptables/iptables.rules']
                hardening_system._execute_command(['sh', '-c', ' '.join(save_cmd)], sudo=True)
                
                # Activer le service iptables-persistent
                persistent_cmd = ['systemctl', 'enable', 'iptables-persistent']
                hardening_system._execute_command(persistent_cmd, sudo=True)
                
                actions.append("Règles iptables sauvegardées de manière persistante")
            else:
                actions.append(f"Erreur application iptables: {stderr}")
            
        except Exception as e:
            logger.error(f"Erreur durcissement iptables: {e}")
            actions.append(f"Erreur durcissement iptables: {e}")
        
        return actions
    
    def apply_firewalld_hardening(self, hardening_system) -> List[str]:
        """Applique le durcissement firewalld"""
        actions = []
        
        try:
            # Sauvegarder la configuration
            backup_cmd = ['firewall-cmd', '--runtime-to-permanent']
            hardening_system._execute_command(backup_cmd, sudo=True)
            
            # Définir la zone par défaut
            default_zone_cmd = ['firewall-cmd', '--set-default-zone=drop']
            hardening_system._execute_command(default_zone_cmd, sudo=True)
            actions.append("Zone par défaut définie sur 'drop'")
            
            # Ajouter les services autorisés
            allowed_ports = self.config['firewall']['allowed_ports']
            
            # Services standard
            services = []
            if 22 in allowed_ports.get('tcp', []):
                services.append('ssh')
            if 80 in allowed_ports.get('tcp', []):
                services.append('http')
            if 443 in allowed_ports.get('tcp', []):
                services.append('https')
            
            for service in services:
                add_service_cmd = ['firewall-cmd', '--permanent', '--add-service', service]
                hardening_system._execute_command(add_service_cmd, sudo=True)
                actions.append(f"Service autorisé: {service}")
            
            # Ports personnalisés
            for port in allowed_ports.get('tcp', []):
                if port not in [22, 80, 443]:
                    add_port_cmd = ['firewall-cmd', '--permanent', '--add-port', f'{port}/tcp']
                    hardening_system._execute_command(add_port_cmd, sudo=True)
                    actions.append(f"Port autorisé: {port}/tcp")
            
            for port in allowed_ports.get('udp', []):
                add_port_cmd = ['firewall-cmd', '--permanent', '--add-port', f'{port}/udp']
                hardening_system._execute_command(add_port_cmd, sudo=True)
                actions.append(f"Port autorisé: {port}/udp")
            
            # Recharger la configuration
            reload_cmd = ['firewall-cmd', '--reload']
            returncode, stdout, stderr = hardening_system._execute_command(reload_cmd, sudo=True)
            
            if returncode == 0:
                actions.append("Firewalld rechargé avec succès")
            else:
                actions.append(f"Erreur rechargement firewalld: {stderr}")
            
        except Exception as e:
            logger.error(f"Erreur durcissement firewalld: {e}")
            actions.append(f"Erreur durcissement firewalld: {e}")
        
        return actions
    
    def apply_nftables_hardening(self, hardening_system) -> List[str]:
        """Applique le durcissement nftables"""
        actions = []
        
        try:
            # Sauvegarder la configuration actuelle
            backup_cmd = ['nft', 'list', 'ruleset', '>', '/etc/nftables.conf.backup']
            hardening_system._execute_command(['sh', '-c', ' '.join(backup_cmd)], sudo=True)
            
            # Configuration nftables sécurisée
            nftables_config = """#!/usr/sbin/nft -f

# Flush les règles existantes
flush ruleset

# Table filter pour IPv4 et IPv6
table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;
        
        # Autoriser le loopback
        iifname "lo" accept
        
        # Autoriser les connexions établies
        ct state established,related accept
        
        # Autoriser ICMP (ping)
        ip protocol icmp accept
        ip6 nexthdr icmpv6 accept
        
        # Autoriser les ports spécifiques
"""
            
            # Ajouter les règles de ports
            allowed_ports = self.config['firewall']['allowed_ports']
            
            for port in allowed_ports.get('tcp', []):
                nftables_config += f"        tcp dport {port} accept\n"
            
            for port in allowed_ports.get('udp', []):
                nftables_config += f"        udp dport {port} accept\n"
            
            # Suite de la configuration
            nftables_config += """
        
        # Rate limiting pour SSH
        tcp dport 22 ct state new limit rate 5/minute accept
        
        # Logging des paquets rejetés
        log prefix "NFTABLES-DROPPED: " group 0
    }
    
    chain forward {
        type filter hook forward priority 0; policy drop;
    }
    
    chain output {
        type filter hook output priority 0; policy accept;
    }
}
"""
            
            # Écrire la configuration
            config_path = '/etc/nftables.conf'
            with open('/tmp/nftables_temp.conf', 'w') as f:
                f.write(nftables_config)
            
            # Copier avec sudo
            cp_cmd = ['cp', '/tmp/nftables_temp.conf', config_path]
            hardening_system._execute_command(cp_cmd, sudo=True)
            
            # Appliquer les règles
            apply_cmd = ['nft', '-f', config_path]
            returncode, stdout, stderr = hardening_system._execute_command(apply_cmd, sudo=True)
            
            if returncode == 0:
                actions.append("Règles nftables appliquées")
                
                # Activer le service
                enable_cmd = ['systemctl', 'enable', '--now', 'nftables']
                hardening_system._execute_command(enable_cmd, sudo=True)
                actions.append("Service nftables activé")
            else:
                actions.append(f"Erreur application nftables: {stderr}")
            
        except Exception as e:
            logger.error(f"Erreur durcissement nftables: {e}")
            actions.append(f"Erreur durcissement nftables: {e}")
        
        return actions
    
    def install_and_configure_firewall(self, hardening_system) -> List[str]:
        """Installe et configure un firewall si aucun n'est présent"""
        actions = []
        
        try:
            # Détecter la distribution
            distro = self.detect_distribution()
            
            if distro in ['debian', 'ubuntu']:
                # Installer UFW
                install_cmd = ['apt', 'install', '-y', 'ufw']
                returncode, stdout, stderr = hardening_system._execute_command(install_cmd, sudo=True)
                
                if returncode == 0:
                    actions.append("UFW installé avec succès")
                    self.firewall_type = 'ufw'
                    ufw_actions = self.apply_ufw_hardening(hardening_system)
                    actions.extend(ufw_actions)
                else:
                    actions.append(f"Échec installation UFW: {stderr}")
            
            elif distro in ['centos', 'rhel', 'fedora']:
                # Installer firewalld
                install_cmd = ['yum', 'install', '-y', 'firewalld']
                hardening_system._execute_command(install_cmd, sudo=True)
                
                actions.append("Firewalld installé avec succès")
                self.firewall_type = 'firewalld'
                firewalld_actions = self.apply_firewalld_hardening(hardening_system)
                actions.extend(firewalld_actions)
            
        except Exception as e:
            logger.error(f"Erreur installation firewall: {e}")
            actions.append(f"Erreur installation firewall: {e}")
        
        return actions
    
    def apply_common_hardening(self, hardening_system) -> List[str]:
        """Applique les durcissements communs"""
        actions = []
        
        try:
            # Désactiver IPv6 si non utilisé (optionnel)
            if self.config['firewall'].get('disable_ipv6', False):
                disable_ipv6_cmd = [
                    'sysctl', '-w', 'net.ipv6.conf.all.disable_ipv6=1'
                ]
                hardening_system._execute_command(disable_ipv6_cmd, sudo=True)
                actions.append("IPv6 désactivé")
            
            # Configurer les paramètres sysctl pour le réseau
            sysctl_config = """
# Protection réseau
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_max_syn_backlog = 2048
net.ipv4.tcp_synack_retries = 2
"""
            
            sysctl_path = '/etc/sysctl.d/99-hardening.conf'
            with open('/tmp/sysctl_temp.conf', 'w') as f:
                f.write(sysctl_config)
            
            cp_cmd = ['cp', '/tmp/sysctl_temp.conf', sysctl_path]
            hardening_system._execute_command(cp_cmd, sudo=True)
            
            # Appliquer les paramètres sysctl
            apply_sysctl_cmd = ['sysctl', '-p', sysctl_path]
            hardening_system._execute_command(apply_sysctl_cmd, sudo=True)
            actions.append("Paramètres réseau sécurisés via sysctl")
            
            # Bloquer les adresses IP suspectes (exemple basique)
            blocklist_path = '/etc/blocklist.txt'
            blocklist_content = """# Liste de blocage d'adresses IP suspectes
# Formats: IP ou réseau CIDR
# 192.168.1.100
# 10.0.0.0/24
"""
            
            with open('/tmp/blocklist_temp.txt', 'w') as f:
                f.write(blocklist_content)
            
            cp_blocklist_cmd = ['cp', '/tmp/blocklist_temp.txt', blocklist_path]
            hardening_system._execute_command(cp_blocklist_cmd, sudo=True)
            actions.append("Fichier de blocage IP créé (à personnaliser)")
            
        except Exception as e:
            logger.error(f"Erreur durcissements communs: {e}")
            actions.append(f"Erreur durcissements communs: {e}")
        
        return actions
    
    def detect_distribution(self) -> str:
        """Détecte la distribution Linux"""
        try:
            with open('/etc/os-release', 'r') as f:
                content = f.read().lower()
                
                if 'ubuntu' in content or 'debian' in content:
                    return 'debian'
                elif 'centos' in content or 'rhel' in content or 'red hat' in content:
                    return 'centos'
                elif 'fedora' in content:
                    return 'fedora'
                elif 'arch' in content:
                    return 'arch'
                else:
                    return 'unknown'
        except:
            return 'unknown'
    
    def generate_firewall_report(self) -> Dict:
        """Génère un rapport détaillé sur la configuration du firewall"""
        report = {
            'firewall_type': self.firewall_type,
            'status': 'unknown',
            'rules': [],
            'open_ports': [],
            'vulnerabilities': self.scan(),
            'config': self.config['firewall']
        }
        
        try:
            # Obtenir le statut
            if self.firewall_type == 'ufw':
                result = subprocess.run(['ufw', 'status'], capture_output=True, text=True)
                if 'Status: active' in result.stdout:
                    report['status'] = 'active'
                
                # Extraire les règles
                for line in result.stdout.split('\n'):
                    if 'ALLOW' in line or 'DENY' in line:
                        report['rules'].append(line.strip())
            
            # Scanner les ports ouverts
            result = subprocess.run(['ss', '-tuln'], capture_output=True, text=True)
            for line in result.stdout.split('\n')[1:]:
                if 'LISTEN' in line:
                    report['open_ports'].append(line.strip())
            
        except Exception as e:
            logger.error(f"Erreur génération rapport firewall: {e}")
            report['error'] = str(e)
        
        return report


# Fonctions d'interface pour le script principal
def scan() -> List[str]:
    """Interface de scan pour le script principal"""
    firewall_manager = FirewallManager()
    return firewall_manager.scan()

def apply_hardening(hardening_system):
    """Interface de durcissement pour le script principal"""
    firewall_manager = FirewallManager()
    firewall_manager.apply_hardening(hardening_system)

def get_firewall_report() -> Dict:
    """Interface de rapport pour le script principal"""
    firewall_manager = FirewallManager()
    return firewall_manager.generate_firewall_report()