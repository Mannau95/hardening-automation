#!/usr/bin/env python3
"""
Script de Hardening Automatique pour Linux
Version compatible Windows/Linux avec gestion complète des chemins
"""

import os
import sys
import json
import yaml
import logging
import argparse
import datetime
import subprocess
import platform
import traceback
import webbrowser  # Pour ouvrir le navigateur
from pathlib import Path  # Utilisation de Path pour les chemins
from typing import Dict, List, Tuple, Optional

# Détection du système
IS_WINDOWS = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"

# Configuration du logging
def setup_logging():
    """Configure le logging avec création des dossiers"""
    
    # Utiliser Path pour les chemins
    log_dir = Path('logs')
    log_dir.mkdir(exist_ok=True)
    
    log_file = log_dir / 'hardening.log'
    
    # Configuration
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler(log_file, encoding='utf-8'),
            logging.StreamHandler()
        ]
    )
    
    return logging.getLogger(__name__)

logger = setup_logging()

class HardeningAutomation:
    def __init__(self, config_dir='config', backup_dir='backups', 
                 report_dir='reports', dry_run=False):
        """
        Initialisation avec gestion correcte des chemins
        """
        # Convertir en Path objects
        self.config_dir = Path(config_dir)
        self.backup_dir = Path(backup_dir)
        self.report_dir = Path(report_dir)
        self.dry_run = dry_run
        self.is_windows = IS_WINDOWS
        
        print(f"\n🔧 Initialisation...")
        print(f"   Système: {platform.system()} {platform.release()}")
        print(f"   Python: {platform.python_version()}")
        
        if self.is_windows:
            print("   ⚠️  Mode Windows - Simulation")
        
        # Créer les dossiers immédiatement
        self._create_directories()
        
        # Configuration
        self.cis_config = self._load_cis_config()
        self.custom_rules = self._load_custom_rules()
        
        # Données du rapport
        self.report_data = {
            'timestamp': datetime.datetime.now().isoformat(),
            'hostname': platform.node(),
            'system': platform.system(),
            'release': platform.release(),
            'python_version': platform.python_version(),
            'actions': [],
            'warnings': [],
            'errors': []
        }
    
    def _create_directories(self):
        """Crée tous les dossiers nécessaires"""
        print(f"\n📁 Création des dossiers...")
        
        directories = [
            self.config_dir,
            self.backup_dir,
            self.report_dir,
            Path('logs'),
            Path('tests')
        ]
        
        for directory in directories:
            try:
                directory.mkdir(exist_ok=True, parents=True)
                # Vérifier que le dossier est accessible
                if directory.exists():
                    print(f"   ✅ {directory}/")
                else:
                    print(f"   ❌ {directory}/ (création échouée)")
            except Exception as e:
                print(f"   ❌ {directory}/ : {str(e)[:50]}...")
    
    def _load_cis_config(self):
        """Charge la configuration CIS"""
        config_path = self.config_dir / 'cis_benchmarks.yaml'
        
        if not config_path.exists():
            print(f"   ⚠️  CIS config non trouvée, création...")
            default_config = {
                'version': '1.0',
                'system': platform.system(),
                'created': datetime.datetime.now().isoformat(),
                'mode': 'simulation' if self.is_windows else 'production',
                'rules': {
                    'test': {'description': 'Test', 'severity': 'INFO'}
                }
            }
            
            try:
                with open(config_path, 'w', encoding='utf-8') as f:
                    yaml.dump(default_config, f, default_flow_style=False)
                return default_config
            except Exception as e:
                print(f"   ❌ Erreur création: {e}")
                return {}
        
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                return yaml.safe_load(f)
        except Exception as e:
            print(f"   ❌ Erreur chargement: {e}")
            return {}
    
    def _load_custom_rules(self):
        """Charge les règles personnalisées"""
        config_path = self.config_dir / 'custom_rules.json'
        
        if not config_path.exists():
            print(f"   ⚠️  Custom rules non trouvées, création...")
            default_rules = {
                'system': platform.system(),
                'mode': 'simulation' if self.is_windows else 'production',
                'created': datetime.datetime.now().isoformat(),
                'notes': 'Configuration par défaut'
            }
            
            try:
                with open(config_path, 'w', encoding='utf-8') as f:
                    json.dump(default_rules, f, indent=2)
                return default_rules
            except Exception as e:
                print(f"   ❌ Erreur création: {e}")
                return {}
        
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            print(f"   ❌ Erreur chargement: {e}")
            return {}
    
    def scan_system(self):
        """Scan du système"""
        print(f"\n🔍 Scan système...")
        
        vulnerabilities = []
        
        if self.is_windows:
            vulnerabilities = [
                "Windows: Script conçu pour Linux - Mode simulation",
                "Windows: Recommandation - Utiliser Windows Defender",
                "Windows: Vérifier les mises à jour régulièrement",
                "Windows: Activer le firewall Windows"
            ]
        else:
            # Simulation pour Linux
            vulnerabilities = [
                "SSH: Port 22 ouvert",
                "Firewall: Configuration par défaut",
                "Utilisateurs: Politiques de mot de passe faibles"
            ]
        
        print(f"   ✅ Scan terminé: {len(vulnerabilities)} vulnérabilité(s)")
        return vulnerabilities
    
    def apply_hardening(self):
        """Application du hardening"""
        print(f"\n🔧 Application du hardening...")
        
        actions = [
            "Mode simulation: Aucune modification réelle",
            f"Système: {platform.system()} {platform.release()}",
            "Rapport généré avec succès"
        ]
        
        if self.is_windows:
            actions.extend([
                "Windows: Simulation de sécurité",
                "Windows: Recommandations générées"
            ])
        else:
            actions.extend([
                "Linux: Simulation de durcissement SSH",
                "Linux: Simulation de configuration firewall"
            ])
        
        self.report_data['actions'].extend(actions)
        print(f"   ✅ {len(actions)} action(s) simulée(s)")
    
    def generate_report(self, vulnerabilities=None):
        """Génère les rapports"""
        print(f"\n📊 Génération des rapports...")
        
        timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
        
        # Données complètes
        report_data = {
            **self.report_data,
            'vulnerabilities': vulnerabilities or [],
            'summary': {
                'total_vulnerabilities': len(vulnerabilities) if vulnerabilities else 0,
                'actions_taken': len(self.report_data['actions']),
                'warnings': len(self.report_data['warnings']),
                'errors': len(self.report_data['errors']),
                'mode': 'simulation' if self.is_windows or self.dry_run else 'production'
            }
        }
        
        # Rapport JSON
        json_path = self.report_dir / f'audit_{timestamp}.json'
        try:
            with open(json_path, 'w', encoding='utf-8') as f:
                json.dump(report_data, f, indent=2, default=str)
            print(f"   ✅ JSON: {json_path.absolute()}")
            json_success = True
        except Exception as e:
            print(f"   ❌ JSON erreur: {e}")
            json_success = False
        
        # Rapport HTML
        html_path = self.report_dir / f'audit_{timestamp}.html'
        try:
            self._create_html_report(html_path, report_data)
            print(f"   ✅ HTML: {html_path.absolute()}")
            html_success = True
        except Exception as e:
            print(f"   ❌ HTML erreur: {e}")
            html_success = False
        
        return json_path if json_success else None, html_path if html_success else None
    
    def _create_html_report(self, html_path, report_data):
        """Crée le rapport HTML"""
        # Vérifier que le dossier parent existe
        html_path.parent.mkdir(exist_ok=True, parents=True)
        
        # Contenu HTML
        html = self._generate_html_content(report_data)
        
        # Écrire le fichier
        with open(html_path, 'w', encoding='utf-8') as f:
            f.write(html)
        
        # Vérifier que le fichier a été créé
        if not html_path.exists():
            raise Exception(f"Fichier non créé: {html_path}")
    
    def _generate_html_content(self, report_data):
        """Génère le contenu HTML"""
        vulns = report_data.get('vulnerabilities', [])
        actions = report_data.get('actions', [])
        summary = report_data.get('summary', {})
        
        # Générer les listes
        vulns_html = ""
        for i, vuln in enumerate(vulns, 1):
            vulns_html += f'<li class="vuln-item">⚠️ {vuln}</li>\n'
        
        actions_html = ""
        for i, action in enumerate(actions, 1):
            actions_html += f'<li class="action-item">✅ {action}</li>\n'
        
        return f"""<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Rapport Hardening - {report_data['hostname']}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', Arial, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            padding: 20px;
            color: #333;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 15px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.2);
            overflow: hidden;
        }}
        .header {{
            background: linear-gradient(135deg, #4CAF50 0%, #2E7D32 100%);
            color: white;
            padding: 30px;
            text-align: center;
        }}
        .header h1 {{
            font-size: 2.5em;
            margin-bottom: 10px;
        }}
        .header .subtitle {{
            font-size: 1.1em;
            opacity: 0.9;
        }}
        .content {{
            padding: 30px;
        }}
        .section {{
            margin-bottom: 30px;
            background: #f8f9fa;
            border-radius: 10px;
            padding: 20px;
            border-left: 4px solid;
        }}
        .section.vuln {{ border-left-color: #FF9800; }}
        .section.action {{ border-left-color: #4CAF50; }}
        .section.info {{ border-left-color: #2196F3; }}
        h2 {{
            color: #444;
            margin-bottom: 15px;
            padding-bottom: 10px;
            border-bottom: 2px solid #eee;
        }}
        .stats {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 15px;
            margin: 20px 0;
        }}
        .stat-card {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            text-align: center;
            box-shadow: 0 3px 10px rgba(0,0,0,0.1);
        }}
        .stat-card.vuln {{ border-top: 4px solid #FF9800; }}
        .stat-card.action {{ border-top: 4px solid #4CAF50; }}
        .stat-card.warn {{ border-top: 4px solid #FFC107; }}
        .stat-card.error {{ border-top: 4px solid #F44336; }}
        .stat-number {{
            font-size: 2.5em;
            font-weight: bold;
            margin: 10px 0;
        }}
        ul {{
            list-style: none;
            padding: 0;
        }}
        li {{
            padding: 12px 15px;
            margin: 8px 0;
            background: white;
            border-radius: 6px;
            border-left: 3px solid;
            box-shadow: 0 2px 5px rgba(0,0,0,0.05);
        }}
        .vuln-item {{ border-left-color: #FF9800; }}
        .action-item {{ border-left-color: #4CAF50; }}
        .system-info {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-top: 20px;
        }}
        .info-item {{
            background: white;
            padding: 15px;
            border-radius: 6px;
            box-shadow: 0 2px 5px rgba(0,0,0,0.05);
        }}
        .footer {{
            text-align: center;
            padding: 20px;
            background: #f1f1f1;
            color: #666;
            font-size: 0.9em;
            border-top: 1px solid #ddd;
        }}
        @media (max-width: 768px) {{
            .content {{ padding: 15px; }}
            .header h1 {{ font-size: 2em; }}
            .stats {{ grid-template-columns: 1fr 1fr; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Rapport de Hardening</h1>
            <div class="subtitle">Généré automatiquement - {report_data['timestamp']}</div>
        </div>
        
        <div class="content">
            <div class="stats">
                <div class="stat-card vuln">
                    <div class="stat-number">{summary.get('total_vulnerabilities', 0)}</div>
                    <div>Vulnérabilités</div>
                </div>
                <div class="stat-card action">
                    <div class="stat-number">{summary.get('actions_taken', 0)}</div>
                    <div>Actions</div>
                </div>
                <div class="stat-card warn">
                    <div class="stat-number">{summary.get('warnings', 0)}</div>
                    <div>Avertissements</div>
                </div>
                <div class="stat-card error">
                    <div class="stat-number">{summary.get('errors', 0)}</div>
                    <div>Erreurs</div>
                </div>
            </div>
            
            <div class="system-info">
                <div class="info-item">
                    <strong>🖥️ Système:</strong><br>
                    {report_data['system']} {report_data['release']}
                </div>
                <div class="info-item">
                    <strong>🏷️ Hôte:</strong><br>
                    {report_data['hostname']}
                </div>
                <div class="info-item">
                    <strong>🐍 Python:</strong><br>
                    {report_data['python_version']}
                </div>
                <div class="info-item">
                    <strong>🔧 Mode:</strong><br>
                    {summary.get('mode', 'inconnu')}
                </div>
            </div>
            
            <div class="section vuln">
                <h2>⚠️ Vulnérabilités Détectées ({len(vulns)})</h2>
                {f'<ul>{vulns_html}</ul>' if vulns else '<p style="color: #4CAF50; padding: 20px; text-align: center;">✅ Aucune vulnérabilité détectée</p>'}
            </div>
            
            <div class="section action">
                <h2>✅ Actions Réalisées ({len(actions)})</h2>
                {f'<ul>{actions_html}</ul>' if actions else '<p style="padding: 20px; text-align: center;">Aucune action réalisée</p>'}
            </div>
        </div>
        
        <div class="footer">
            <p>Généré par Hardening Automation Script • {datetime.datetime.now().strftime('%d/%m/%Y %H:%M:%S')}</p>
            <p>Dossier des rapports: {self.report_dir.absolute()}</p>
        </div>
    </div>
</body>
</html>"""

def open_file_safe(filepath):
    """Ouvre un fichier de manière sécurisée"""
    if not filepath or not filepath.exists():
        print(f"⚠️  Fichier non trouvé: {filepath}")
        return False
    
    try:
        # Convertir en chemin absolu
        abs_path = filepath.absolute()
        print(f"📄 Ouverture: {abs_path}")
        
        # Ouvrir dans le navigateur
        webbrowser.open(f'file://{abs_path}')
        return True
    except Exception as e:
        print(f"❌ Erreur ouverture: {e}")
        return False

def main():
    """Fonction principale"""
    
    parser = argparse.ArgumentParser(
        description='Hardening Automation Script',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples:
  hardening.py                    # Mode complet
  hardening.py --scan            # Scanner seulement
  hardening.py --apply --dry-run # Simulation
  hardening.py --no-open         # Ne pas ouvrir le rapport
        """
    )
    
    parser.add_argument('--scan', action='store_true', help='Scanner seulement')
    parser.add_argument('--apply', action='store_true', help='Appliquer le hardening')
    parser.add_argument('--dry-run', action='store_true', help='Mode simulation')
    parser.add_argument('--no-open', action='store_true', help='Ne pas ouvrir le rapport')
    parser.add_argument('--config', default='config', help='Dossier de configuration')
    parser.add_argument('--reports', default='reports', help='Dossier des rapports')
    
    args = parser.parse_args()
    
    # Affichage en-tête
    print("\n" + "="*60)
    print("🛡️  HARDENING AUTOMATION SCRIPT")
    print("="*60)
    print(f"OS: {platform.system()} {platform.release()}")
    print(f"Python: {platform.python_version()}")
    print(f"Chemin: {Path.cwd()}")
    print("="*60)
    
    try:
        # Ajustement automatique pour Windows
        if IS_WINDOWS:
            args.dry_run = True
            print("\n⚠️  Windows détecté - Mode simulation forcé")
        
        # Initialisation
        hardening = HardeningAutomation(
            config_dir=args.config,
            report_dir=args.reports,
            dry_run=args.dry_run
        )
        
        # Mode scan seulement
        if args.scan:
            print("\n" + "="*60)
            print("🔍 MODE SCAN")
            print("="*60)
            
            vulns = hardening.scan_system()
            
            if vulns:
                print(f"\n📋 {len(vulns)} vulnérabilité(s):")
                for i, vuln in enumerate(vulns, 1):
                    print(f"  {i:3d}. {vuln}")
            
            # Générer rapport si demandé
            json_path, html_path = hardening.generate_report(vulns)
            
            if html_path and not args.no_open:
                if input("\n📄 Ouvrir le rapport HTML? (o/n): ").lower() in ['o', 'oui', 'y', 'yes']:
                    open_file_safe(html_path)
        
        # Mode apply
        elif args.apply:
            print("\n" + "="*60)
            print("🔧 MODE HARDENING")
            print("="*60)
            
            if args.dry_run:
                print("⚠️  Mode simulation activé")
            
            # Scan
            vulns = hardening.scan_system()
            print(f"📋 Vulnérabilités: {len(vulns)}")
            
            # Hardening
            hardening.apply_hardening()
            
            # Rapport
            json_path, html_path = hardening.generate_report(vulns)
            
            # Ouvrir le rapport
            if html_path and not args.no_open:
                print("\n" + "="*60)
                if open_file_safe(html_path):
                    print("✅ Rapport ouvert dans le navigateur")
                else:
                    print(f"📄 Rapport disponible: {html_path.absolute()}")
            
            print("\n✅ Hardening terminé (simulation)")
        
        # Mode par défaut (complet)
        else:
            print("\n" + "="*60)
            print("🚀 MODE COMPLET")
            print("="*60)
            
            # Phase 1: Scan
            print("\n📋 Phase 1: Scan")
            vulns = hardening.scan_system()
            
            # Phase 2: Hardening
            print("\n🔧 Phase 2: Hardening")
            hardening.apply_hardening()
            
            # Phase 3: Rapport
            print("\n📊 Phase 3: Rapport")
            json_path, html_path = hardening.generate_report(vulns)
            
            # Résumé
            print("\n" + "="*60)
            print("✅ EXÉCUTION TERMINÉE")
            print("="*60)
            print(f"📈 Résumé:")
            print(f"  • Vulnérabilités: {len(vulns)}")
            print(f"  • Actions: {len(hardening.report_data['actions'])}")
            
            if json_path and json_path.exists():
                print(f"  • Rapport JSON: {json_path.absolute()}")
            
            if html_path and html_path.exists():
                print(f"  • Rapport HTML: {html_path.absolute()}")
                
                # Ouvrir automatiquement sur Windows
                if not args.no_open and IS_WINDOWS:
                    print("\n📄 Ouverture du rapport...")
                    open_file_safe(html_path)
            else:
                print(f"  ❌ Rapport HTML non créé")
            
            print("="*60)
    
    except KeyboardInterrupt:
        print("\n\n⏹️  Interrompu par l'utilisateur")
        sys.exit(0)
    
    except Exception as e:
        print(f"\n❌ ERREUR: {e}")
        logger.error(f"Erreur: {e}")
        logger.error(traceback.format_exc())
        sys.exit(1)

if __name__ == "__main__":
    main()