// Monde fictif de Sentinelle : alertes, télémétrie, règles. Tout est inventé.
(function () {
  const D = window.SNT_DATA;
  const pad = n => String(n).padStart(2, '0');
  const fmt = s => `${pad(Math.floor(s / 3600))}:${pad(Math.floor(s / 60) % 60)}:${pad(s % 60)}`;
  const T = (h, m, s) => h * 3600 + m * 60 + s;

  const alerts = [
    { t: '08:41:02', host: 'WKS-RH-02', sev: 'moyenne', rule: 'R-011', title: 'Script PowerShell non signé exécuté', status: 'Fermée (faux positif)' },
    { t: '08:57:44', host: 'SRV-FILE-01', sev: 'faible', rule: 'R-002', title: 'Connexion RDP depuis un nouvel hôte interne', status: 'Fermée' },
    { t: '09:14:09', host: 'WKS-COMPTA-07', sev: 'critique', rule: 'R-007', title: 'Application Office lançant un interpréteur de commandes', status: 'Ouverte' },
    { t: '09:52:30', host: 'WKS-DEV-12', sev: 'moyenne', rule: 'R-011', title: 'Script PowerShell non signé exécuté', status: 'En cours' },
    { t: '10:20:18', host: 'WKS-COMPTA-03', sev: 'faible', rule: 'R-040', title: 'Clé USB de stockage connectée', status: 'Fermée' },
  ];

  const W = 'C:\\Windows\\System32\\';
  const U = 'C:\\Users\\l.martin\\';
  const ev = [];
  const add = (s, o) => ev.push(Object.assign({ s, t: fmt(s), host: 'WKS-COMPTA-07' }, o));

  // Démarrage de session (bruit légitime)
  add(T(8, 58, 2), { type: 'ProcessCreate', pid: 2204, ppid: 1980, image: 'C:\\Windows\\explorer.exe', cmd: 'C:\\Windows\\explorer.exe', user: 'CORP\\l.martin' });
  add(T(8, 58, 40), { type: 'ProcessCreate', pid: 3384, ppid: 2204, image: U + 'AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe', cmd: 'Teams.exe --process-start-reason=AutoStart', user: 'CORP\\l.martin' });
  add(T(9, 1, 12), { type: 'ProcessCreate', pid: 4120, ppid: 2204, image: 'C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE', cmd: '"OUTLOOK.EXE" /recycle', user: 'CORP\\l.martin' });
  add(T(9, 3, 55), { type: 'ProcessCreate', pid: 4488, ppid: 2204, image: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', cmd: 'chrome.exe --profile-directory=Default', user: 'CORP\\l.martin' });
  add(T(9, 13, 30), { type: 'FileCreate', pid: 4120, image: 'OUTLOOK.EXE', path: U + 'Downloads\\facture_novembre.docm' });

  // Chaîne d'attaque
  add(T(9, 13, 42), { type: 'ProcessCreate', pid: 5532, ppid: 4120, image: 'C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE', cmd: '"WINWORD.EXE" /n "' + U + 'Downloads\\facture_novembre.docm" /o ""', user: 'CORP\\l.martin' });
  add(T(9, 14, 5), { type: 'ProcessCreate', pid: 5980, ppid: 5532, image: W + 'WindowsPowerShell\\v1.0\\powershell.exe', cmd: 'powershell.exe -nop -w hidden -enc ' + D.psB64, user: 'CORP\\l.martin' });
  add(T(9, 14, 20), { type: 'FileCreate', pid: 5980, image: 'powershell.exe', path: 'C:\\Users\\Public\\msupd.dll' });
  add(T(9, 14, 22), { type: 'FileCreate', pid: 5980, image: 'powershell.exe', path: 'C:\\Users\\Public\\svc_upd.exe' });
  add(T(9, 14, 31), { type: 'ProcessCreate', pid: 4812, ppid: 5980, image: W + 'rundll32.exe', cmd: 'rundll32.exe C:\\Users\\Public\\msupd.dll,Start', user: 'CORP\\l.martin' });
  add(T(9, 14, 31), { type: 'ImageLoad', pid: 4812, image: 'rundll32.exe', path: 'C:\\Users\\Public\\msupd.dll', signed: 'non' });
  add(T(9, 14, 38), { type: 'ProcessCreate', pid: 6100, ppid: 5980, image: W + 'reg.exe', cmd: 'reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v OneDriveSyncHelper /d "rundll32.exe C:\\Users\\Public\\msupd.dll,Start" /f', user: 'CORP\\l.martin' });
  add(T(9, 14, 38), { type: 'RegistrySet', pid: 6100, image: 'reg.exe', key: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\OneDriveSyncHelper', value: 'rundll32.exe C:\\Users\\Public\\msupd.dll,Start' });
  add(T(9, 31, 12), { type: 'ProcessCreate', pid: 6240, ppid: 4812, image: 'C:\\Users\\Public\\svc_upd.exe', cmd: 'C:\\Users\\Public\\svc_upd.exe -q', user: 'CORP\\l.martin' });
  add(T(9, 31, 14), { type: 'ProcessAccess', pid: 6240, image: 'C:\\Users\\Public\\svc_upd.exe', target: W + 'lsass.exe', tpid: 712, access: '0x1010' });
  add(T(9, 31, 19), { type: 'FileCreate', pid: 6240, image: 'svc_upd.exe', path: 'C:\\Users\\Public\\Libraries\\cache.bin' });

  // Bruit : Defender interroge LSASS, Windows Update, Teams
  [T(9, 5, 0), T(9, 35, 0), T(10, 5, 0), T(10, 35, 0)].forEach(s =>
    add(s, { type: 'ProcessAccess', pid: 3120, image: 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe', target: W + 'lsass.exe', tpid: 712, access: '0x1000' }));
  for (let s = T(9, 0, 0); s < T(11, 0, 0); s += 300)
    add(s + 7, { type: 'NetworkConnect', pid: 1288, image: W + 'svchost.exe', dst: '13.107.4.50', port: 443 });
  for (let s = T(9, 0, 0); s < T(11, 0, 0); s += 60)
    add(s + 23, { type: 'NetworkConnect', pid: 3384, image: 'Teams.exe', dst: '52.112.' + (100 + (s / 60) % 7) + '.' + (10 + (s / 60) % 13), port: 443 });
  // Beacon C2 : toutes les 90 s
  for (let s = T(9, 15, 0); s < T(11, 0, 0); s += 90)
    add(s, { type: 'NetworkConnect', pid: 4812, image: 'rundll32.exe', dst: '185.62.190.44', port: 8443 });
  // Fausse piste
  add(T(9, 44, 10), { type: 'NetworkConnect', pid: 4488, image: 'chrome.exe', dst: '142.250.179.110', port: 443 });
  add(T(10, 2, 51), { type: 'NetworkConnect', pid: 4120, image: 'OUTLOOK.EXE', dst: '40.99.10.66', port: 443 });

  ev.sort((a, b) => a.s - b.s);

  const rules = [
    { id: 'R-007', name: 'Office lançant un interpréteur', level: 'critique', text:
`id: R-007
title: Application Office lançant un interpréteur de commandes
logsource: ProcessCreate
match:
  ParentImage endswith \\WINWORD.EXE | \\EXCEL.EXE | \\POWERPNT.EXE
  Image endswith \\powershell.exe | \\cmd.exe | \\wscript.exe
level: critique` },
    { id: 'R-011', name: 'PowerShell non signé', level: 'moyenne', text:
`id: R-011
title: Script PowerShell non signé exécuté
logsource: ScriptLoad
match:
  Image endswith \\powershell.exe
  ScriptPath endswith .ps1
  Signed equals non
level: moyenne` },
    { id: 'R-014', name: 'Vol d\'identifiants LSASS', level: 'critique', text:
`id: R-014
title: Accès mémoire suspect à LSASS (vol d'identifiants)
logsource: ProcessAccess
match:
  TargetImage endswith \\lsass.exe
  SourceImage endswith \\mimikatz.exe
level: critique
# note dev : "on verra pour élargir plus tard" — J.B., 2024` },
    { id: 'R-019', name: 'DLL non signée chargée', level: 'haute', text:
`id: R-019
title: DLL non signée chargée par rundll32
logsource: ImageLoad
match:
  Image endswith \\rundll32.exe
  Signed equals non
# soumise aux exclusions globales (voir plus bas)
level: haute` },
    { id: 'R-021', name: 'Beacon réseau', level: 'haute', text:
`id: R-021
title: Connexions répétées vers une même IP (beacon C2)
logsource: NetworkConnect
group_by: DestinationIp
threshold: count > 50 per 1h
level: haute` },
    { id: 'R-030', name: 'Persistance clé Run', level: 'moyenne', text:
`id: R-030
title: Nouvelle valeur dans une clé Run
logsource: RegistrySet
match:
  TargetObject contains \\CurrentVersion\\Run\\
exclude:
  TargetObject contains \\Run\\OneDrive
# exclusion ajoutée après 300 faux positifs OneDrive
level: moyenne` },
  ];

  const exclusions = `# Exclusions globales (chemins ignorés par tous les moteurs)
C:\\Users\\Public\\
C:\\Program Files\\Kerberos Labs\\Sentinelle\\
# ajouté par le support le 12/03 : "l'appli métier de compta plante"`;

  window.SNT_WORLD = { alerts, events: ev, rules, exclusions };
})();
