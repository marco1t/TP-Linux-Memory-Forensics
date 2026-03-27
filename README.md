# Scripts d'Investigation Linux - Mémoire RAM

J'ai créé ce dépôt pour répertorier les scripts Python sur-mesure que j'ai développés afin d'analyser rapidement le contenu binaire de la mémoire vive (`memory.vmem`) et des métadonnées de la VM (`memory.vmsn`) lors de mon investigation numérique sur le poste de Walter O'Reilley (serveur Ubuntu). 

Ces scripts m'ont permis de simuler un extracteur hexadécimal et de chercher très efficacement des chaînes de caractères cruciales (strings) au sein d'un fichier lourd de plus de 4 Go.

## Fichiers inclus

1. **`fast_search.py`** : J'ai codé ce script pour rechercher la chaîne `youtube_downloader.elf` et `1001:1001` (format `/etc/passwd`) afin de trouver :
   * L'URL (IP : `64.23.144.215`) de téléchargement du malware.
   * Le nom complet de l'utilisateur ajouté secrètement (`systemservice`).
   * **Sortie correspondante :** `fast_out_utf8.txt`
   
2. **`search_ip_path.py`** : J'ai écrit ce script pour chercher le chemin complet de la persistence, c'est-à-dire le fichier exécuté `nettstat` suite à la commande cron de l'acteur malveillant.
   * Il trouve l'utilisation du malware dans `/usr/bin/nettstat`.
   * **Sortie correspondante :** `search_ip_path_out_utf8.txt`

3. **`find_ip.py`** : Autre script de recherche réseau que j'ai produit pour affiner l'extraction de l'IP depuis les configurations.
4. **`search_mem.py`** : Mon premier prototype de script utilisant les Expressions Régulières (Regex). Je l'ai rapidement abandonné vis-à-vis d'une recherche binaire pure (`.find()`) beaucoup plus véloce vu la taille massive en RAM, d'où `fast_search` et les autres que j'ai fini par utiliser.

## Ligne de Commande IP
Afin d'extraire l'IP exacte assignée à l'environnement, j'ai injecté une instruction PowerShell ciblant le dump d'état VMware `memory.vmsn` (qui a trouvé l'IP `192.168.8.11`) :

```powershell
Select-String -Path "memory.vmsn" -Pattern '(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)' -AllMatches | % { $_.Matches } | % { $_.Value } | Sort-Object -Unique > vmsn_ips.txt
```

Auteur : Roulem Baitiche
