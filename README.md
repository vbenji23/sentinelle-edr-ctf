en ligne sur https://vbenji23.github.io/sentinelle-edr-ctf/

# ◈ Sentinelle — CTF EDR

Un CTF jouable dans le navigateur sur le thème des **EDR** (Endpoint Detection & Response).

> Le 27 novembre, une APT a compromis un poste chez un client protégé par **Sentinelle**, l'EDR fictif de Kerberos Labs. Une seule alerte a été levée. À toi de comprendre ce que l'EDR n'a pas vu, de reproduire ses angles morts en labo, puis de **corriger ses règles de détection**.

## Chapitres

| # | Chapitre | Thème |
|---|----------|-------|
| 01 | Console | Lecture d'alertes, arbre de processus |
| 02 | Télémétrie | Événements bruts façon Sysmon, décodage |
| 03 | Règles | Audit de règles de détection inspirées de Sigma |
| 04 | Labo | Terminal simulé : rejouer l'attaque contre les règles |
| 05 | Éditeur de règles | Ingénierie de détection : tout détecter, zéro faux positif |
| 06 | Quarantaine | Forensic d'un échantillon chiffré |

**18 drapeaux.** Les réponses sont vérifiées par empreinte SHA-256 côté client : aucune réponse en clair dans le code.

## Jouer

- En ligne : activer GitHub Pages sur la branche `main` (dossier racine).
- En local : ouvrir `index.html` dans un navigateur. Aucune dépendance, aucun serveur.

Outils utiles : CyberChef, un œil attentif, et de la patience.

## Avertissement

Tout est **fictif et simulé** : entreprise, EDR, APT, adresses IP, échantillons. Aucun code malveillant, aucune technique d'évasion réelle. Le « labo » ne fait qu'évaluer des règles de détection écrites pour le jeu. Projet pédagogique.

Pas de solution ni de write-up dans ce dépôt.

---
Benjamin Vincenti — Guardia Cyber School
