#!/usr/bin/env python3
"""
Module de durcissement des utilisateurs et permissions
"""

import subprocess
import pwd
import grp
import os

class UserHardening:
    def __init__(self, hardening_manager):
        self.manager = hardening_manager
    
    def run_checks(self):
        """Exécute toutes les vérifications utilisateurs"""
        checks = [
            (self.check_empty_passwords, self.remediate_empty_passwords),
            (self.check_password_policy, self.remediate_password_policy),
            (self.check_sudo_timeout, self.remediate_sudo_timeout),
            (self.check_unnecessary_users, self.remediate_unnecessary_users)
        ]
        
        for i, (check_func, remediate_func) in enumerate(checks, 1):
            self.manager.run_check(
                check_id=f"USER.{i}",
                description=check_func.__doc__,
                check_func=check_func,
                remediate_func=remediate_func,
                severity='high'
            )
    
    def check_empty_passwords(self):
        """Vérifie les comptes sans mot de passe"""
        try:
            result = subprocess.run(
                ["awk", '-F:', '($2 == "" ) { print $1 }', '/etc/shadow'],
                capture_output=True,
                text=True,
                check=False
            )
            
            users_without_passwords = result.stdout.strip().split('\n')
            users_without_passwords = [u for u in users_without_passwords if u]
            
            if not users_without_passwords:
                return 'PASSED', "Aucun compte sans mot de passe"
            else:
                return 'FAILED', f"Comptes sans mot de passe: {', '.join(users_without_passwords)}"
        except Exception as e:
            return 'ERROR', f"Erreur de vérification: {str(e)}"
    
    def remediate_empty_passwords(self):
        """Désactive les comptes sans mot de passe"""
        try:
            result = subprocess.run(
                ["awk", '-F:', '($2 == "" ) { print $1 }', '/etc/shadow'],
                capture_output=True,
                text=True,
                check=False
            )
            
            users_without_passwords = result.stdout.strip().split('\n')
            
            for user in users_without_passwords:
                if user:
                    subprocess.run(['passwd', '-l', user], check=False)
            
            return {'success': True, 'message': f"{len(users_without_passwords)} comptes désactivés"}
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    def check_password_policy(self):
        """Vérifie la politique de mot de passe"""
        try:
            checks = []
            
            # Vérifier PAM configuration
            pam_file = '/etc/pam.d/common-password'
            if os.path.exists(pam_file):
                with open(pam_file, 'r') as f:
                    content = f.read()
                    
                    if 'minlen=12' in content:
                        checks.append(('minlen', 'PASSED'))
                    else:
                        checks.append(('minlen', 'FAILED'))
                    
                    if 'remember=5' in content:
                        checks.append(('remember', 'PASSED'))
                    else:
                        checks.append(('remember', 'FAILED'))
            
            # Vérifier /etc/login.defs
            login_defs = '/etc/login.defs'
            if os.path.exists(login_defs):
                with open(login_defs, 'r') as f:
                    content = f.read()
                    
                    if 'PASS_MAX_DAYS 90' in content:
                        checks.append(('max_days', 'PASSED'))
                    else:
                        checks.append(('max_days', 'FAILED'))
            
            failed = [c[0] for c in checks if c[1] == 'FAILED']
            if not failed:
                return 'PASSED', "Politique de mot de passe conforme"
            else:
                return 'FAILED', f"Échecs: {', '.join(failed)}"
        except Exception as e:
            return 'ERROR', f"Erreur de vérification: {str(e)}"
    
    def remediate_password_policy(self):
        """Configure la politique de mot de passe"""
        try:
            # Configurer PAM
            pam_cmds = [
                "echo 'password requisite pam_pwquality.so retry=3 minlen=12 difok=3' >> /etc/pam.d/common-password",
                "echo 'password required pam_unix.so sha512 shadow nullok remember=5' >> /etc/pam.d/common-password"
            ]
            
            for cmd in pam_cmds:
                subprocess.run(cmd, shell=True, check=True)
            
            # Configurer login.defs
            subprocess.run(
                "sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 90/' /etc/login.defs",
                shell=True,
                check=True
            )
            
            return {'success': True, 'message': 'Politique de mot de passe configurée'}
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    def check_sudo_timeout(self):
        """Vérifie le timeout sudo"""
        try:
            sudoers_file = '/etc/sudoers'
            if os.path.exists(sudoers_file):
                with open(sudoers_file, 'r') as f:
                    content = f.read()
                    
                    if 'timestamp_timeout=15' in content:
                        return 'PASSED', "Timeout sudo configuré à 15 minutes"
            
            return 'FAILED', "Timeout sudo non configuré"
        except Exception as e:
            return 'ERROR', f"Erreur de vérification: {str(e)}"
    
    def remediate_sudo_timeout(self):
        """Configure le timeout sudo"""
        try:
            sudoers_line = "Defaults        timestamp_timeout=15"
            
            # Ajouter à sudoers
            with open('/etc/sudoers', 'a') as f:
                f.write(f"\n{sudoers_line}\n")
            
            return {'success': True, 'message': 'Timeout sudo configuré'}
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    def check_unnecessary_users(self):
        """Vérifie les utilisateurs système inutiles"""
        try:
            unnecessary_users = ['games', 'lp', 'news', 'uucp', 'www-data']
            found_users = []
            
            for user in unnecessary_users:
                try:
                    pwd.getpwnam(user)
                    found_users.append(user)
                except KeyError:
                    pass
            
            if not found_users:
                return 'PASSED', "Aucun utilisateur inutile trouvé"
            else:
                return 'WARNING', f"Utilisateurs système détectés: {', '.join(found_users)}"
        except Exception as e:
            return 'ERROR', f"Erreur de vérification: {str(e)}"
    
    def remediate_unnecessary_users(self):
        """Désactive les utilisateurs inutiles"""
        try:
            users_to_disable = ['games', 'lp', 'news', 'uucp']
            
            for user in users_to_disable:
                try:
                    pwd.getpwnam(user)
                    subprocess.run(['usermod', '-L', user], check=False)
                    subprocess.run(['usermod', '-s', '/sbin/nologin', user], check=False)
                except KeyError:
                    pass
            
            return {'success': True, 'message': 'Utilisateurs inutiles désactivés'}
        except Exception as e:
            return {'success': False, 'message': str(e)}