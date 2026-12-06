"""SentinelAV — antivirus open-source en Python pur.

Moteur de détection multi-couches :
  1. Signatures (hash SHA-256/MD5 de malwares connus)
  2. Règles de chaînes (mini-YARA par sous-chaînes/regex pondérées)
  3. Analyse heuristique des exécutables PE (entropie, imports, sections)
  4. Détection de pièges de nommage (double extension, caractères trompeurs)
"""

__version__ = "1.0.3"
# NE PAS modifier __name__ ici : il doit rester "sentinel" pour que les imports
# de sous-modules (from sentinel import x) fonctionnent correctement.
