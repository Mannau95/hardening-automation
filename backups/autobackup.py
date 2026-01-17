#!/usr/bin/env python3
"""
Système de backup automatique pour les fichiers modifiés
"""

import os
import sys
import shutil
import hashlib
import logging
import datetime
import tarfile
import gzip
import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

class BackupManager:
    """Gestionnaire de sauvegardes automatiques"""
    
    def __init__(self, backup_dir: str = "backups", max_backups: int = 30):
        self.backup_dir = Path(backup_dir)
        self.max_backups = max_backups
        self.manifest_file = self.backup_dir / "backup_manifest.json"
        self.initialize_backup_system()
    
    def initialize_backup_system(self):
        """Initialise le système de sauvegarde"""
        self.backup_dir.mkdir(exist_ok=True, parents=True)
        
        if not self.manifest_file.exists():
            self.manifest = {
                'version': '1.0',
                'created': datetime.datetime.now().isoformat(),
                'backups': [],
                'files_tracked': {}
            }
            self.save_manifest()
        else:
            self.load_manifest()
    
    def load_manifest(self):
        """Charge le manifest des sauvegardes"""
        try:
            with open(self.manifest_file, 'r') as f:
                self.manifest = json.load(f)
        except Exception as e:
            logger.error(f"Erreur chargement manifest: {e}")
            self.manifest = {
                'version': '1.0',
                'created': datetime.datetime.now().isoformat(),
                'backups': [],
                'files_tracked': {}
            }
    
    def save_manifest(self):
        """Sauvegarde le manifest"""
        try:
            with open(self.manifest_file, 'w') as f:
                json.dump(self.manifest, f, indent=2)
        except Exception as e:
            logger.error(f"Erreur sauvegarde manifest: {e}")
    
    def calculate_file_hash(self, filepath: str) -> str:
        """Calcule le hash MD5 d'un fichier"""
        try:
            with open(filepath, 'rb') as f:
                file_hash = hashlib.md5()
                chunk = f.read(8192)
                while chunk:
                    file_hash.update(chunk)
                    chunk = f.read(8192)
            return file_hash.hexdigest()
        except Exception as e:
            logger.error(f"Erreur calcul hash {filepath}: {e}")
            return ""
    
    def backup_file(self, filepath: str, reason: str = "modification") -> Tuple[bool, str]:
        """
        Sauvegarde un fichier avec versioning
        
        Returns:
            Tuple (success, backup_path)
        """
        filepath = Path(filepath)
        
        if not filepath.exists():
            logger.error(f"Fichier à sauvegarder non trouvé: {filepath}")
            return False, ""
        
        try:
            # Créer un nom de backup unique
            timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
            backup_name = f"{filepath.name}.backup_{timestamp}"
            backup_path = self.backup_dir / backup_name
            
            # Copier le fichier
            shutil.copy2(filepath, backup_path)
            
            # Calculer le hash
            file_hash = self.calculate_file_hash(filepath)
            backup_hash = self.calculate_file_hash(backup_path)
            
            # Enregistrer dans le manifest
            backup_info = {
                'original_path': str(filepath),
                'backup_path': str(backup_path),
                'timestamp': timestamp,
                'datetime': datetime.datetime.now().isoformat(),
                'reason': reason,
                'original_hash': file_hash,
                'backup_hash': backup_hash,
                'size': os.path.getsize(filepath)
            }
            
            self.manifest['backups'].append(backup_info)
            
            # Mettre à jour le tracking des fichiers
            if str(filepath) not in self.manifest['files_tracked']:
                self.manifest['files_tracked'][str(filepath)] = []
            
            self.manifest['files_tracked'][str(filepath)].append({
                'backup_path': str(backup_path),
                'timestamp': timestamp,
                'hash': backup_hash
            })
            
            self.save_manifest()
            
            logger.info(f"Backup créé: {backup_path}")
            return True, str(backup_path)
            
        except Exception as e:
            logger.error(f"Erreur backup {filepath}: {e}")
            return False, ""
    
    def backup_directory(self, dirpath: str, reason: str = "modification") -> Tuple[bool, str]:
        """
        Sauvegarde un répertoire entier
        
        Returns:
            Tuple (success, backup_archive_path)
        """
        dirpath = Path(dirpath)
        
        if not dirpath.exists():
            logger.error(f"Répertoire à sauvegarder non trouvé: {dirpath}")
            return False, ""
        
        try:
            # Créer un nom d'archive unique
            timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
            archive_name = f"{dirpath.name}_fullbackup_{timestamp}.tar.gz"
            archive_path = self.backup_dir / archive_name
            
            # Créer l'archive
            with tarfile.open(archive_path, 'w:gz') as tar:
                tar.add(dirpath, arcname=dirpath.name)
            
            # Enregistrer dans le manifest
            backup_info = {
                'original_path': str(dirpath),
                'backup_path': str(archive_path),
                'timestamp': timestamp,
                'datetime': datetime.datetime.now().isoformat(),
                'reason': f"full backup: {reason}",
                'size': os.path.getsize(archive_path),
                'type': 'directory'
            }
            
            self.manifest['backups'].append(backup_info)
            self.save_manifest()
            
            logger.info(f"Backup répertoire créé: {archive_path}")
            return True, str(archive_path)
            
        except Exception as e:
            logger.error(f"Erreur backup répertoire {dirpath}: {e}")
            return False, ""
    
    def create_system_snapshot(self, snapshot_name: str = None) -> Tuple[bool, str]:
        """
        Crée un snapshot système des fichiers critiques
        """
        if not snapshot_name:
            timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
            snapshot_name = f"system_snapshot_{timestamp}"
        
        snapshot_dir = self.backup_dir / snapshot_name
        snapshot_dir.mkdir(exist_ok=True)
        
        # Liste des fichiers système critiques à sauvegarder
        critical_files = [
            '/etc/passwd',
            '/etc/shadow',
            '/etc/group',
            '/etc/sudoers',
            '/etc/ssh/sshd_config',
            '/etc/hosts',
            '/etc/hostname',
            '/etc/resolv.conf',
            '/etc/fstab',
            '/etc/crontab',
            '/etc/apt/sources.list',  # Pour Debian/Ubuntu
            '/etc/yum.repos.d/',  # Pour RHEL/CentOS
        ]
        
        backed_up_files = []
        
        for filepath in critical_files:
            path = Path(filepath)
            if path.exists():
                try:
                    if path.is_dir():
                        # Sauvegarder le répertoire
                        dir_backup = snapshot_dir / path.name
                        shutil.copytree(path, dir_backup)
                        backed_up_files.append(str(path))
                    else:
                        # Sauvegarder le fichier
                        shutil.copy2(path, snapshot_dir)
                        backed_up_files.append(str(path))
                except Exception as e:
                    logger.warning(f"Impossible de sauvegarder {path}: {e}")
        
        # Créer un fichier d'index pour le snapshot
        index_file = snapshot_dir / "snapshot_index.json"
        index_data = {
            'snapshot_name': snapshot_name,
            'created': datetime.datetime.now().isoformat(),
            'files_backed_up': backed_up_files,
            'system_info': {
                'hostname': os.uname().nodename,
                'system': os.uname().sysname,
                'release': os.uname().release
            }
        }
        
        with open(index_file, 'w') as f:
            json.dump(index_data, f, indent=2)
        
        # Compresser le snapshot
        archive_name = f"{snapshot_name}.tar.gz"
        archive_path = self.backup_dir / archive_name
        
        with tarfile.open(archive_path, 'w:gz') as tar:
            tar.add(snapshot_dir, arcname=snapshot_name)
        
        # Supprimer le répertoire temporaire
        shutil.rmtree(snapshot_dir)
        
        # Enregistrer dans le manifest
        backup_info = {
            'original_path': 'system_snapshot',
            'backup_path': str(archive_path),
            'timestamp': datetime.datetime.now().strftime('%Y%m%d_%H%M%S'),
            'datetime': datetime.datetime.now().isoformat(),
            'reason': 'system_snapshot',
            'size': os.path.getsize(archive_path),
            'type': 'system_snapshot',
            'files_included': backed_up_files
        }
        
        self.manifest['backups'].append(backup_info)
        self.save_manifest()
        
        logger.info(f"Snapshot système créé: {archive_path}")
        return True, str(archive_path)
    
    def restore_file(self, backup_path: str, target_path: str = None, 
                    verify_hash: bool = True) -> Tuple[bool, str]:
        """
        Restaure un fichier depuis une sauvegarde
        
        Returns:
            Tuple (success, message)
        """
        backup_path = Path(backup_path)
        
        if not backup_path.exists():
            return False, f"Backup non trouvé: {backup_path}"
        
        try:
            # Trouver l'info du backup dans le manifest
            backup_info = None
            for backup in self.manifest['backups']:
                if backup['backup_path'] == str(backup_path):
                    backup_info = backup
                    break
            
            if not backup_info:
                return False, "Backup non trouvé dans le manifest"
            
            # Déterminer le chemin cible
            if target_path:
                restore_path = Path(target_path)
            else:
                restore_path = Path(backup_info['original_path'])
            
            # Vérifier si le fichier de destination existe déjà
            if restore_path.exists():
                # Créer un backup du fichier existant avant restauration
                timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
                existing_backup = restore_path.parent / f"{restore_path.name}.pre_restore_{timestamp}"
                shutil.copy2(restore_path, existing_backup)
                logger.info(f"Backup créé avant restauration: {existing_backup}")
            
            # Restaurer le fichier
            shutil.copy2(backup_path, restore_path)
            
            # Vérifier le hash si demandé
            if verify_hash:
                restored_hash = self.calculate_file_hash(restore_path)
                if restored_hash != backup_info.get('backup_hash'):
                    logger.warning(f"Hash mismatch après restauration: {restore_path}")
                    return False, "Échec vérification hash après restauration"
            
            logger.info(f"Fichier restauré: {restore_path}")
            return True, f"Fichier restauré avec succès: {restore_path}"
            
        except Exception as e:
            logger.error(f"Erreur restauration {backup_path}: {e}")
            return False, f"Erreur restauration: {e}"
    
    def restore_snapshot(self, snapshot_path: str, verify: bool = True) -> Tuple[bool, str]:
        """
        Restaure un snapshot système
        """
        snapshot_path = Path(snapshot_path)
        
        if not snapshot_path.exists():
            return False, f"Snapshot non trouvé: {snapshot_path}"
        
        try:
            # Extraire le snapshot dans un répertoire temporaire
            temp_dir = self.backup_dir / "temp_restore"
            if temp_dir.exists():
                shutil.rmtree(temp_dir)
            
            with tarfile.open(snapshot_path, 'r:gz') as tar:
                tar.extractall(temp_dir)
            
            # Lire l'index du snapshot
            snapshot_name = snapshot_path.stem.replace('.tar.gz', '')
            index_file = temp_dir / snapshot_name / "snapshot_index.json"
            
            if not index_file.exists():
                return False, "Fichier d'index du snapshot non trouvé"
            
            with open(index_file, 'r') as f:
                index_data = json.load(f)
            
            restored_files = []
            failed_files = []
            
            # Restaurer chaque fichier
            for filepath in index_data['files_backed_up']:
                source_file = temp_dir / snapshot_name / Path(filepath).name
                target_file = Path(filepath)
                
                if source_file.exists():
                    try:
                        # Créer un backup du fichier existant
                        if target_file.exists():
                            timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
                            backup_name = f"{target_file.name}.pre_snapshot_restore_{timestamp}"
                            backup_path = self.backup_dir / backup_name
                            shutil.copy2(target_file, backup_path)
                        
                        # Restaurer le fichier
                        if source_file.is_dir():
                            if target_file.exists():
                                shutil.rmtree(target_file)
                            shutil.copytree(source_file, target_file)
                        else:
                            shutil.copy2(source_file, target_file)
                        
                        restored_files.append(filepath)
                        
                    except Exception as e:
                        logger.error(f"Erreur restauration {filepath}: {e}")
                        failed_files.append(f"{filepath}: {e}")
            
            # Nettoyer le répertoire temporaire
            shutil.rmtree(temp_dir)
            
            # Résultat
            if failed_files:
                message = f"Snapshot restauré partiellement\n"
                message += f"Fichiers restaurés: {len(restored_files)}\n"
                message += f"Échecs: {len(failed_files)}\n"
                message += "\n".join(failed_files)
                return False, message
            else:
                message = f"Snapshot restauré avec succès\n"
                message += f"Fichiers restaurés: {len(restored_files)}"
                return True, message
            
        except Exception as e:
            logger.error(f"Erreur restauration snapshot: {e}")
            return False, f"Erreur restauration snapshot: {e}"
    
    def list_backups(self, filter_type: str = None) -> List[Dict]:
        """
        Liste toutes les sauvegardes
        """
        if filter_type:
            return [b for b in self.manifest['backups'] if b.get('type') == filter_type]
        return self.manifest['backups']
    
    def cleanup_old_backups(self):
        """
        Supprime les anciennes sauvegardes pour respecter max_backups
        """
        backups = self.list_backups()
        
        if len(backups) <= self.max_backups:
            return
        
        # Trier par date (plus ancien en premier)
        backups.sort(key=lambda x: x.get('timestamp', ''))
        
        # Supprimer les plus anciens
        to_delete = backups[:len(backups) - self.max_backups]
        
        deleted_count = 0
        for backup in to_delete:
            backup_path = Path(backup['backup_path'])
            if backup_path.exists():
                try:
                    backup_path.unlink()
                    deleted_count += 1
                    logger.info(f"Backup supprimé: {backup_path}")
                except Exception as e:
                    logger.error(f"Erreur suppression {backup_path}: {e}")
        
        # Mettre à jour le manifest
        self.manifest['backups'] = backups[len(to_delete):]
        self.save_manifest()
        
        logger.info(f"Nettoyage: {deleted_count} anciennes sauvegardes supprimées")
    
    def get_backup_stats(self) -> Dict:
        """
        Retourne des statistiques sur les sauvegardes
        """
        total_size = 0
        file_types = {}
        
        for backup in self.manifest['backups']:
            backup_path = Path(backup['backup_path'])
            if backup_path.exists():
                total_size += backup.get('size', 0)
            
            backup_type = backup.get('type', 'file')
            file_types[backup_type] = file_types.get(backup_type, 0) + 1
        
        return {
            'total_backups': len(self.manifest['backups']),
            'total_size_bytes': total_size,
            'total_size_human': self.format_size(total_size),
            'by_type': file_types,
            'files_tracked': len(self.manifest['files_tracked']),
            'oldest_backup': min([b.get('timestamp') for b in self.manifest['backups']], default='N/A'),
            'newest_backup': max([b.get('timestamp') for b in self.manifest['backups']], default='N/A')
        }
    
    def format_size(self, size_bytes: int) -> str:
        """Formate la taille en format humain"""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:.2f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.2f} PB"
    
    def search_backups(self, search_term: str) -> List[Dict]:
        """
        Recherche dans les sauvegardes
        """
        results = []
        
        for backup in self.manifest['backups']:
            if (search_term.lower() in backup.get('original_path', '').lower() or
                search_term.lower() in backup.get('reason', '').lower() or
                search_term.lower() in backup.get('timestamp', '').lower()):
                results.append(backup)
        
        return results
    
    def verify_backup_integrity(self) -> Dict:
        """
        Vérifie l'intégrité de toutes les sauvegardes
        """
        results = {
            'total': 0,
            'verified': 0,
            'failed': 0,
            'missing': 0,
            'details': []
        }
        
        for backup in self.manifest['backups']:
            results['total'] += 1
            backup_path = Path(backup['backup_path'])
            
            if not backup_path.exists():
                results['missing'] += 1
                results['details'].append({
                    'backup': backup['backup_path'],
                    'status': 'missing',
                    'error': 'Fichier non trouvé'
                })
                continue
            
            if 'backup_hash' in backup:
                current_hash = self.calculate_file_hash(backup_path)
                if current_hash == backup['backup_hash']:
                    results['verified'] += 1
                    results['details'].append({
                        'backup': backup['backup_path'],
                        'status': 'verified',
                        'hash_match': True
                    })
                else:
                    results['failed'] += 1
                    results['details'].append({
                        'backup': backup['backup_path'],
                        'status': 'corrupted',
                        'error': 'Hash mismatch'
                    })
            else:
                # Pas de hash enregistré, on ne peut pas vérifier
                results['details'].append({
                    'backup': backup['backup_path'],
                    'status': 'unknown',
                    'error': 'Pas de hash enregistré'
                })
        
        return results


# Fonctions utilitaires pour le script principal
def backup_critical_system_files():
    """Sauvegarde automatique des fichiers système critiques"""
    backup_mgr = BackupManager()
    
    critical_files = [
        '/etc/ssh/sshd_config',
        '/etc/passwd',
        '/etc/shadow',
        '/etc/group',
        '/etc/sudoers',
        '/etc/hosts',
        '/etc/fstab'
    ]
    
    results = []
    for filepath in critical_files:
        success, backup_path = backup_mgr.backup_file(filepath, "automatic_system_backup")
        if success:
            results.append(f"✓ {filepath} -> {backup_path}")
        else:
            results.append(f"✗ {filepath} (échec)")
    
    return results

def create_pre_hardening_snapshot():
    """Crée un snapshot système avant le hardening"""
    backup_mgr = BackupManager()
    timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    snapshot_name = f"pre_hardening_{timestamp}"
    
    success, snapshot_path = backup_mgr.create_system_snapshot(snapshot_name)
    
    if success:
        return f"Snapshot créé: {snapshot_path}"
    else:
        return f"Échec création snapshot"

def cleanup_backup_files(days_old: int = 30):
    """Nettoie les sauvegardes plus anciennes que X jours"""
    backup_mgr = BackupManager()
    
    old_backups = []
    cutoff_date = datetime.datetime.now() - datetime.timedelta(days=days_old)
    
    for backup in backup_mgr.manifest['backups']:
        backup_date = datetime.datetime.fromisoformat(backup['datetime'])
        if backup_date < cutoff_date:
            old_backups.append(backup)
    
    deleted_count = 0
    for backup in old_backups:
        backup_path = Path(backup['backup_path'])
        if backup_path.exists():
            try:
                backup_path.unlink()
                deleted_count += 1
            except Exception as e:
                logger.error(f"Erreur suppression {backup_path}: {e}")
    
    # Mettre à jour le manifest
    backup_mgr.manifest['backups'] = [
        b for b in backup_mgr.manifest['backups'] 
        if datetime.datetime.fromisoformat(b['datetime']) >= cutoff_date
    ]
    backup_mgr.save_manifest()
    
    return f"{deleted_count} anciennes sauvegardes supprimées"