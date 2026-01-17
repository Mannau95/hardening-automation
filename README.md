🎯 Présentation
Hardening Automation Script est un outil de sécurité automatisé multi-plateforme (Linux, Windows en simulation), détecte et corrige automatiquement les faiblesses de sécurité. Il génère des rapports détaillés et crée des sauvegardes avant toute modification.

🎯 Objectifs
Automatiser les processus de durcissement sécurité

Standardiser les configurations selon les meilleures pratiques

Documenter toutes les modifications effectuées

Éduquer sur les bonnes pratiques de sécurité

🚀 Fonctionnalités
🔍 Scan Intelligent
Détection automatique des vulnérabilités

Analyse complète du système

Support multi-plateforme (Linux, Windows en simulation)

🔧 Correction Automatique
Application des correctifs de sécurité

Mode simulation (dry-run) pour tests

Sauvegarde automatique avant modification

📊 Reporting Avancé
Rapports HTML interactifs

Exports JSON pour intégration

Historique des modifications

Statistiques détaillées

🛡️ Modules Spécialisés
SSH Hardening - Configuration sécurisée SSH

Firewall Management - UFW, iptables, firewalld

User Management - Politiques utilisateurs

System Audit - Configuration auditd

Service Hardening - Désactivation services inutiles

🔄 Gestion des Versions
Backups automatiques versionnés

Rollback possible

Journalisation complète


## 🔧 Installation

```bash
# 1. Clonez le repository
git clone https://github.com/Mannau95/hardening-automation.git
cd hardening-automation

# 2. Installez les dépendances
pip install -r requirements.txt

# 3. Configurez les règles (optionnel)
cp config/cis_benchmarks.yaml.example config/cis_benchmarks.yaml
cp config/custom_rules.json.example config/custom_rules.json

# 4. Exécuter le script de setup
sudo python3 setup.py

# 5. Installer les dépendances
sudo pip3 install -r requirements.txt

# 6. Rendre le script exécutable
sudo chmod +x hardening.py

python setup.py
sudo python3 hardening.py --scan
sudo python3 hardening.py --scan --report
sudo python3 hardening.py --apply --dry-run  # Simulation d'abord
sudo python3 hardening.py --apply           # Application réelle
sudo python3 hardening.py --scan --report --output audit_complet.html
sudo python3 hardening.py --cleanup-days 30