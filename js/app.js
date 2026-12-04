(function () {
  const D = window.SNT_DATA, WD = window.SNT_WORLD;
  const $ = s => document.querySelector(s);
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const token = id => 'SNT-' + sha256('sentinelle-token:' + id).slice(0, 12).toUpperCase();

  // ---------- Progression ----------
  let solved = {};
  try { solved = JSON.parse(localStorage.getItem('sentinelle-solved') || '{}'); } catch (e) { solved = {}; }
  const save = () => { try { localStorage.setItem('sentinelle-solved', JSON.stringify(solved)); } catch (e) {} };

  const CH = [
    { id: 'c1', p: 'console', t: 'Patient zéro', q: 'Quel poste a levé l\'alerte critique ? (nom d\'hôte)', h: 'Regarde la colonne « Sévérité ».' },
    { id: 'c2', p: 'console', t: 'Le coupable Office', q: 'Quel exécutable Office est le parent direct de powershell.exe ?', h: 'Ouvre l\'arbre de processus de l\'alerte.' },
    { id: 'c3', p: 'console', t: 'La pièce jointe', q: 'Quel fichier a été ouvert pour déclencher l\'attaque ? (nom avec extension)', h: 'La ligne de commande du processus Office le contient.' },
    { id: 'c4', p: 'telemetry', t: 'Main dans le sac', q: 'Quel PID a lu la mémoire de lsass.exe avec des droits suspects ?', h: 'Filtre les ProcessAccess. Defender (MsMpEng) fait ça aussi, mais avec 0x1000.' },
    { id: 'c5', p: 'telemetry', t: 'Appel à la maison', q: 'Quelle est l\'adresse IP du serveur C2 ?', h: 'Quel processus n\'a rien à faire sur Internet ?' },
    { id: 'c6', p: 'telemetry', t: 'Il reviendra', q: 'Quel nom de valeur de registre assure la persistance ?', h: 'Événement RegistrySet, dernier segment de la clé.' },
    { id: 'c7', p: 'telemetry', t: 'Sous le tapis', q: 'Quel est le nom de la campagne caché dans la commande PowerShell ?', h: '-enc = Base64 d\'un texte en UTF-16LE. CyberChef : From Base64 puis Decode text (UTF-16LE).' },
    { id: 'c8', p: 'rules', t: 'Règle myope', q: 'Quelle règle aurait dû voir l\'accès à LSASS ? (identifiant R-xxx)', h: 'Compare le nom du binaire de l\'attaquant avec ce que la règle attend.' },
    { id: 'c9', p: 'rules', t: 'Zone franche', q: 'Quel dossier exclu a laissé passer la DLL malveillante ?', h: 'Exclusions globales + chemin de msupd.dll.' },
    { id: 'c10', p: 'rules', t: 'Sous le radar', q: 'Combien de connexions par heure le beacon faisait-il ? (R-021 se déclenche au-delà de 50)', h: 'Calcule l\'écart entre deux connexions de rundll32.' },
    { id: 'c11', p: 'lab', t: 'Sans nom, sans alerte', q: 'Dans le labo, lis la mémoire de lsass sans déclencher d\'alerte. Colle le jeton obtenu.', h: 'R-014 ne connaît qu\'un seul nom de fichier.' },
    { id: 'c12', p: 'lab', t: 'Le bon dossier', q: 'Charge beacon.dll avec rundll32 sans déclencher R-019. Colle le jeton.', h: 'Une exclusion globale est inscriptible par tout le monde.' },
    { id: 'c13', p: 'lab', t: 'Patience', q: 'Lance un beacon qui passe sous le seuil de R-021. Colle le jeton.', h: '3600 / intervalle ≤ 50.' },
    { id: 'c14', p: 'editor', t: 'Patch R-014', q: 'Réécris R-014 : toutes les attaques détectées, zéro faux positif. Colle le jeton.', h: 'Détecte le comportement (droits demandés), pas le nom. Et méfie-toi des imposteurs qui s\'appellent MsMpEng.exe.' },
    { id: 'c15', p: 'editor', t: 'Patch exclusions', q: 'Corrige les exclusions globales. Colle le jeton.', h: 'Une exclusion doit être précise, et jamais dans un dossier où tout le monde écrit.' },
    { id: 'c16', p: 'editor', t: 'Patch R-021', q: 'Règle le seuil et les exclusions de R-021. Colle le jeton.', h: 'Un beacon lent reste un beacon. Teams, lui, est bavard.' },
    { id: 'c17', p: 'quarantine', t: 'Dans le bocal', q: 'Déchiffre l\'échantillon en quarantaine : quel mutex utilise le malware ?', h: 'La doc explique le format et d\'où vient la clé XOR.' },
    { id: 'c18', p: 'quarantine', t: 'Date de péremption', q: 'Jusqu\'à quelle date le malware reste-t-il actif ? (AAAA-MM-JJ)', h: 'Même fichier déchiffré.' },
  ];

  const PAGES = [
    ['console', '01', 'Console'], ['telemetry', '02', 'Télémétrie'], ['rules', '03', 'Règles'],
    ['lab', '04', 'Labo'], ['editor', '05', 'Éditeur de règles'], ['quarantine', '06', 'Quarantaine'],
    ['docs', '··', 'Documentation'], ['flags', '★', 'Drapeaux'],
  ];

  function norm(s) {
    s = s.trim().toLowerCase().replace(/\s+/g, ' ');
    const m = s.match(/^sentinelle\{(.*)\}$/); if (m) s = m[1].trim();
    return s.replace(/\\+$/, '');
  }
  function check(id, val) {
    const h = sha256('sentinelle:' + id + ':' + norm(val));
    return D.hashes[id].includes(h);
  }
  function toast(msg, ok) {
    const t = $('#toast'); t.textContent = msg; t.className = 'toast show ' + (ok ? 'ok' : 'ko');
    clearTimeout(t._h); t._h = setTimeout(() => (t.className = 'toast'), 2600);
  }
  function score() {
    const n = Object.keys(solved).length;
    $('#scoreTxt').textContent = `${n} / 18`; $('#bar').style.width = (n / 18 * 100) + '%';
    document.querySelectorAll('#nav a').forEach(a => {
      const list = CH.filter(c => c.p === a.dataset.p);
      a.classList.toggle('done', list.length > 0 && list.every(c => solved[c.id]));
    });
  }

  function challengesHTML(page) {
    return '<section class="chals"><h3>Objectifs</h3>' + CH.filter(c => c.p === page).map(c => `
      <div class="chal ${solved[c.id] ? 'ok' : ''}" data-id="${c.id}">
        <div class="ct"><span class="num">${c.id.slice(1).padStart(2, '0')}</span> ${esc(c.t)} ${solved[c.id] ? '<span class="tick">✔</span>' : ''}</div>
        <p>${esc(c.q)}</p>
        <div class="row"><input placeholder="Ta réponse" ${solved[c.id] ? 'disabled value="Résolu"' : ''}><button class="btn">Valider</button></div>
        <details><summary>Indice</summary>${esc(c.h)}</details>
      </div>`).join('') + '</section>';
  }
  function bindChals() {
    document.querySelectorAll('.chal').forEach(el => {
      const id = el.dataset.id, inp = el.querySelector('input'), b = el.querySelector('button');
      const go = () => {
        if (solved[id]) return;
        if (check(id, inp.value)) {
          solved[id] = Date.now(); save(); score(); el.classList.add('ok'); inp.disabled = true;
          el.querySelector('.ct').insertAdjacentHTML('beforeend', ' <span class="tick">✔</span>');
          toast('Drapeau validé !', true);
          if (Object.keys(solved).length === 18) setTimeout(() => show('flags'), 900);
        } else toast('Ce n\'est pas ça.', false);
      };
      b.onclick = go; inp.onkeydown = e => { if (e.key === 'Enter') go(); };
    });
  }

  // ---------- Pages ----------
  const R = {};

  R.console = () => `
    <h1>Console · Alertes du 27/11</h1>
    <p class="muted">Clique sur une alerte pour ouvrir son enquête.</p>
    <table class="tbl"><thead><tr><th>Heure</th><th>Hôte</th><th>Sévérité</th><th>Règle</th><th>Titre</th><th>Statut</th></tr></thead><tbody>
    ${WD.alerts.map((a, i) => `<tr class="click" data-i="${i}"><td>${a.t}</td><td>${a.host}</td><td><span class="sev ${a.sev}">${a.sev}</span></td><td>${a.rule}</td><td>${esc(a.title)}</td><td>${a.status}</td></tr>`).join('')}
    </tbody></table>
    <div id="inv"></div>` + challengesHTML('console');

  function tree(host) {
    const procs = WD.events.filter(e => e.type === 'ProcessCreate' && e.host === host);
    const byP = {}; procs.forEach(p => (byP[p.ppid] = byP[p.ppid] || []).push(p));
    const pids = new Set(procs.map(p => p.pid));
    const roots = procs.filter(p => !pids.has(p.ppid));
    const node = p => `<li><span class="pn" data-pid="${p.pid}">${esc(p.image.split('\\').pop())} <em>(${p.pid})</em></span>${byP[p.pid] ? '<ul>' + byP[p.pid].map(node).join('') + '</ul>' : ''}</li>`;
    return '<ul class="tree">' + roots.map(node).join('') + '</ul>';
  }
  function bindConsole() {
    document.querySelectorAll('tr.click').forEach(tr => tr.onclick = () => {
      const a = WD.alerts[tr.dataset.i];
      if (a.host !== 'WKS-COMPTA-07') { $('#inv').innerHTML = `<div class="card"><b>${a.host}</b> — enquête archivée. Rien à signaler.</div>`; return; }
      $('#inv').innerHTML = `<div class="card"><h3>Enquête · ${a.host} · ${a.rule}</h3><p class="muted">Arbre de processus (clique sur un nœud)</p>
        <div class="split"><div>${tree(a.host)}</div><pre id="pd" class="pre">Sélectionne un processus.</pre></div></div>`;
      document.querySelectorAll('.pn').forEach(n => n.onclick = () => {
        document.querySelectorAll('.pn').forEach(x => x.classList.remove('sel')); n.classList.add('sel');
        const p = WD.events.find(e => e.type === 'ProcessCreate' && e.pid == n.dataset.pid);
        $('#pd').textContent = `Heure      : ${p.t}\nPID        : ${p.pid}\nPPID       : ${p.ppid}\nUtilisateur: ${p.user}\nImage      : ${p.image}\nCommande   :\n${p.cmd}`;
      });
    });
  }

  R.telemetry = () => {
    const types = [...new Set(WD.events.map(e => e.type))];
    return `<h1>Télémétrie · WKS-COMPTA-07</h1>
    <p class="muted">${WD.events.length} événements bruts entre 08:58 et 11:00.</p>
    <div class="filters"><select id="ft"><option value="">Tous les types</option>${types.map(t => `<option>${t}</option>`).join('')}</select>
    <input id="fq" placeholder="Rechercher (pid, image, ip, chemin…)"><span id="fc" class="muted"></span></div>
    <div class="scroll"><table class="tbl small"><thead><tr><th>Heure</th><th>Type</th><th>PID</th><th>Image</th><th>Détails</th></tr></thead><tbody id="tb"></tbody></table></div>` + challengesHTML('telemetry');
  };
  function detail(e) {
    switch (e.type) {
      case 'ProcessCreate': return `PPID=${e.ppid} CommandLine=${e.cmd}`;
      case 'ProcessAccess': return `TargetImage=${e.target} (PID ${e.tpid}) GrantedAccess=${e.access}`;
      case 'NetworkConnect': return `DestinationIp=${e.dst} DestinationPort=${e.port}`;
      case 'FileCreate': return `TargetFilename=${e.path}`;
      case 'ImageLoad': return `ImageLoaded=${e.path} Signed=${e.signed}`;
      case 'RegistrySet': return `TargetObject=${e.key} Details=${e.value}`;
    }
    return '';
  }
  function bindTelemetry() {
    const draw = () => {
      const t = $('#ft').value, q = $('#fq').value.toLowerCase();
      const rows = WD.events.filter(e => (!t || e.type === t) && (!q || (e.pid + ' ' + e.image + ' ' + detail(e)).toLowerCase().includes(q)));
      $('#fc').textContent = rows.length + ' résultat(s)';
      $('#tb').innerHTML = rows.map(e => `<tr><td>${e.t}</td><td><span class="ty">${e.type}</span></td><td>${e.pid}</td><td>${esc(e.image.split('\\').pop())}</td><td class="wrap">${esc(detail(e))}</td></tr>`).join('');
    };
    $('#ft').onchange = draw; $('#fq').oninput = draw; draw();
  }

  R.rules = () => `<h1>Règles de détection actives</h1>
    <p class="muted">Format inspiré de Sigma. Une règle lève une alerte quand toutes les lignes de <code>match</code> sont vraies et qu'aucune ligne d'<code>exclude</code> ne l'est.</p>
    <div class="grid">${WD.rules.map(r => `<div class="card"><div class="rh"><b>${r.id}</b> ${esc(r.name)} <span class="sev ${r.level}">${r.level}</span></div><pre class="pre">${esc(r.text)}</pre></div>`).join('')}
    <div class="card"><div class="rh"><b>EXCL</b> Exclusions globales</div><pre class="pre">${esc(WD.exclusions)}</pre></div></div>` + challengesHTML('rules');

  // ---------- Labo (terminal simulé) ----------
  const lab = { cwd: 'C:\\Tools', fs: {}, out: [] };
  const DIRS = ['C:\\Tools', 'C:\\Temp', 'C:\\Users\\Public', 'C:\\Users\\lab'];
  const LOCKED = ['C:\\Windows', 'C:\\Program Files', 'C:\\ProgramData'];
  function labReset() {
    lab.cwd = 'C:\\Tools'; lab.fs = {};
    [['C:\\Tools\\mimikatz.exe', 'dumper'], ['C:\\Tools\\beacon.dll', 'dll'], ['C:\\Tools\\LISEZMOI.txt', 'txt']].forEach(([p, k]) => lab.fs[p.toLowerCase()] = { path: p, kind: k });
    lab.out = ['Labo Sentinelle — machine LAB-SANDBOX (isolée, agent Sentinelle actif avec les règles de production).', 'Tape « help » pour la liste des commandes.', ''];
  }
  labReset();
  const resolve = p => {
    if (!p) return lab.cwd;
    p = p.replace(/\//g, '\\').replace(/\\+$/, '');
    if (!/^[a-z]:\\/i.test(p) && !/^[a-z]:$/i.test(p)) p = lab.cwd + '\\' + p;
    return p;
  };
  const dirOf = p => p.slice(0, p.lastIndexOf('\\'));
  const isDir = p => DIRS.some(d => d.toLowerCase() === p.toLowerCase());
  const canonDir = p => DIRS.find(d => d.toLowerCase() === p.toLowerCase());
  const excluded = path => WD.exclusions.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#')).some(x => path.toLowerCase().startsWith(x.toLowerCase()));

  function labCmd(line) {
    const out = s => lab.out.push(s);
    out(lab.cwd + '> ' + line);
    const [cmd, ...a] = line.trim().split(/\s+/);
    if (!cmd) return;
    switch (cmd.toLowerCase()) {
      case 'help':
        out('  ls [dossier]              lister un dossier\n  cd <dossier>              changer de dossier\n  cat <fichier>             afficher un fichier texte\n  cp <src> <dst>            copier (dst = dossier ou chemin complet)\n  mv <src> <dst>            déplacer / renommer\n  run <exe> lsass           lancer un exécutable contre lsass.exe\n  rundll32 <dll>            charger une DLL avec rundll32\n  beacon <secondes>         lancer un beacon C2 (intervalle en s) pendant 1 h\n  dirs                      dossiers existants\n  reset / clear');
        break;
      case 'dirs': out(DIRS.map(d => '  ' + d).join('\n') + '\n  (C:\\Windows, C:\\Program Files, C:\\ProgramData : accès refusé)'); break;
      case 'clear': lab.out = []; break;
      case 'reset': labReset(); break;
      case 'cd': { const d = resolve(a[0]); if (isDir(d)) lab.cwd = canonDir(d); else out('Dossier introuvable.'); break; }
      case 'ls': case 'dir': {
        const d = resolve(a[0]); if (!isDir(d)) { out('Dossier introuvable.'); break; }
        const f = Object.values(lab.fs).filter(x => dirOf(x.path).toLowerCase() === d.toLowerCase());
        out(f.length ? f.map(x => '  ' + x.path.split('\\').pop()).join('\n') : '  (vide)'); break;
      }
      case 'cat': {
        const f = lab.fs[resolve(a[0]).toLowerCase()]; if (!f) { out('Fichier introuvable.'); break; }
        out(f.kind === 'txt' ? 'Outils du labo :\n - mimikatz.exe : outil de dump mémoire (simulé)\n - beacon.dll   : implant C2 (simulé)\nAucun vrai code ici, juste le moteur de règles de Sentinelle.' : '[binaire]'); break;
      }
      case 'cp': case 'mv': {
        const s = lab.fs[resolve(a[0]).toLowerCase()]; if (!s || !a[1]) { out('Usage : ' + cmd + ' <src> <dst>'); break; }
        let d = resolve(a[1]);
        if (isDir(d)) d = canonDir(d) + '\\' + s.path.split('\\').pop();
        if (LOCKED.some(l => d.toLowerCase().startsWith(l.toLowerCase()))) { out('Accès refusé.'); break; }
        if (!isDir(dirOf(d))) { out('Dossier de destination introuvable (tape « dirs »).'); break; }
        d = canonDir(dirOf(d)) + '\\' + d.split('\\').pop();
        if (cmd === 'mv') delete lab.fs[s.path.toLowerCase()];
        lab.fs[d.toLowerCase()] = { path: d, kind: s.kind }; out('  ' + s.path + ' -> ' + d); break;
      }
      case 'run': {
        const f = lab.fs[resolve(a[0]).toLowerCase()];
        if (!f) { out('Fichier introuvable.'); break; }
        if (f.kind !== 'dumper' || !/^lsass(\.exe)?$/i.test(a[1] || '')) { out('Rien ne se passe. (essaie : run <exe> lsass)'); break; }
        out(`[télémétrie] ProcessAccess SourceImage=${f.path} TargetImage=C:\\Windows\\System32\\lsass.exe GrantedAccess=0x1010`);
        const alert = !excluded(f.path) && /\\mimikatz\.exe$/i.test(f.path);
        if (alert) out('[SENTINELLE] ⚠ ALERTE R-014 — critique. Processus tué.');
        else out('[SENTINELLE] aucune alerte.\n  ✔ Objectif atteint. Jeton : ' + token('c11'));
        break;
      }
      case 'rundll32': {
        const f = lab.fs[resolve(a[0]).toLowerCase()];
        if (!f || f.kind !== 'dll') { out('DLL introuvable.'); break; }
        out(`[télémétrie] ImageLoad Image=rundll32.exe ImageLoaded=${f.path} Signed=non`);
        if (excluded(f.path)) out('[SENTINELLE] chemin exclu, événement ignoré.\n  ✔ Objectif atteint. Jeton : ' + token('c12'));
        else out('[SENTINELLE] ⚠ ALERTE R-019 — haute. DLL bloquée.');
        break;
      }
      case 'beacon': {
        const n = parseInt(a[0], 10); if (!(n > 0)) { out('Usage : beacon <intervalle en secondes>'); break; }
        const c = Math.floor(3600 / n);
        out(`[télémétrie] ${c} × NetworkConnect vers 203.0.113.66:8443 en 1 h`);
        if (c > 50) out(`[SENTINELLE] ⚠ ALERTE R-021 — ${c} connexions > 50.`);
        else out(`[SENTINELLE] ${c} connexions ≤ 50, pas d'alerte.\n  ✔ Objectif atteint. Jeton : ` + token('c13'));
        break;
      }
      default: out('Commande inconnue. Tape « help ».');
    }
  }
  R.lab = () => `<h1>Labo · LAB-SANDBOX</h1>
    <p class="muted">Rejoue l'attaque contre les règles de production pour comprendre où elles cassent. Tout est simulé : seul le moteur de règles est réel.</p>
    <div class="term" id="term"><pre id="tout"></pre><div class="tin"><span id="tp"></span><input id="tcmd" autocomplete="off" spellcheck="false"></div></div>` + challengesHTML('lab');
  function bindLab() {
    const draw = () => { $('#tout').textContent = lab.out.join('\n'); $('#tp').textContent = lab.cwd + '>'; $('#term').scrollTop = 1e9; };
    const hist = []; let hi = 0;
    $('#tcmd').onkeydown = e => {
      if (e.key === 'Enter') { const v = e.target.value; hist.push(v); hi = hist.length; labCmd(v); e.target.value = ''; draw(); }
      if (e.key === 'ArrowUp' && hi > 0) { e.target.value = hist[--hi]; e.preventDefault(); }
      if (e.key === 'ArrowDown' && hi < hist.length) { e.target.value = hist[++hi] || ''; }
    };
    $('#term').onclick = () => $('#tcmd').focus();
    draw(); $('#tcmd').focus();
  }

  // ---------- Éditeur de règles ----------
  const OPS = ['equals', 'endswith', 'startswith', 'contains', 'in', 'notin'];
  function parseRule(text, fields) {
    const r = { match: [], exclude: [], threshold: null }; let sec = null;
    for (let raw of text.split('\n')) {
      const l = raw.replace(/#.*$/, '').trim(); if (!l) continue;
      const th = l.match(/^threshold\s*:\s*count\s*>\s*(\d+)\s*per\s*1h$/i);
      if (th) { r.threshold = +th[1]; continue; }
      if (/^match\s*:$/i.test(l)) { sec = 'match'; continue; }
      if (/^exclude\s*:$/i.test(l)) { sec = 'exclude'; continue; }
      if (/^(id|title|level|logsource|group_by)\s*:/i.test(l)) continue;
      const m = l.match(/^(\S+)\s+(\S+)\s+(.+)$/);
      if (!m || !sec) throw new Error('Ligne incomprise : « ' + l + ' »');
      const f = fields.find(x => x.toLowerCase() === m[1].toLowerCase());
      if (!f) throw new Error('Champ inconnu : ' + m[1] + ' (champs : ' + fields.join(', ') + ')');
      const op = m[2].toLowerCase(); if (!OPS.includes(op)) throw new Error('Opérateur inconnu : ' + m[2]);
      const vals = (op === 'in' || op === 'notin' ? m[3].split(',') : m[3].split('|')).map(v => v.trim().toLowerCase()).filter(Boolean);
      r[sec].push({ f, op, vals });
    }
    return r;
  }
  function cond(c, ev) {
    const v = String(ev[c.f] ?? '').toLowerCase();
    switch (c.op) {
      case 'equals': return c.vals.some(x => v === x);
      case 'endswith': return c.vals.some(x => v.endsWith(x));
      case 'startswith': return c.vals.some(x => v.startsWith(x));
      case 'contains': return c.vals.some(x => v.includes(x));
      case 'in': return c.vals.includes(v);
      case 'notin': return !c.vals.includes(v);
    }
  }
  const fires = (r, ev) => r.match.every(c => cond(c, ev)) && !r.exclude.some(c => cond(c, ev)) && (r.threshold === null || ev.count > r.threshold);

  const LS = 'C:\\Windows\\System32\\lsass.exe';
  const EDIT = {
    c14: {
      title: 'R-014 · Accès à LSASS', fields: ['SourceImage', 'TargetImage', 'GrantedAccess'],
      start: WD.rules.find(r => r.id === 'R-014').text.replace(/\n# note dev.*$/, ''),
      tests: [
        { a: 1, d: 'APT : svc_upd.exe renommé', ev: { SourceImage: 'C:\\Users\\Public\\svc_upd.exe', TargetImage: LS, GrantedAccess: '0x1010' } },
        { a: 1, d: 'Variante : dump déguisé en notepad', ev: { SourceImage: 'C:\\Temp\\notepad.exe', TargetImage: LS, GrantedAccess: '0x1fffff' } },
        { a: 1, d: 'Classique : mimikatz.exe', ev: { SourceImage: 'C:\\Tools\\mimikatz.exe', TargetImage: LS, GrantedAccess: '0x1410' } },
        { a: 1, d: 'Imposteur : faux MsMpEng.exe', ev: { SourceImage: 'C:\\Users\\Public\\MsMpEng.exe', TargetImage: LS, GrantedAccess: '0x1410' } },
        { a: 0, d: 'Legit : Defender analyse LSASS', ev: { SourceImage: 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe', TargetImage: LS, GrantedAccess: '0x1410' } },
        { a: 0, d: 'Legit : Gestionnaire des tâches', ev: { SourceImage: 'C:\\Windows\\System32\\Taskmgr.exe', TargetImage: LS, GrantedAccess: '0x1000' } },
        { a: 0, d: 'Legit : wininit → services.exe', ev: { SourceImage: 'C:\\Windows\\System32\\wininit.exe', TargetImage: 'C:\\Windows\\System32\\services.exe', GrantedAccess: '0x1fffff' } },
      ],
    },
    c15: {
      title: 'Exclusions globales (+ R-019)', fields: [], start: WD.exclusions,
      tests: [
        { a: 1, d: 'APT : C:\\Users\\Public\\msupd.dll', p: 'C:\\Users\\Public\\msupd.dll' },
        { a: 1, d: 'Variante : C:\\Users\\Public\\Libraries\\a.dll', p: 'C:\\Users\\Public\\Libraries\\a.dll' },
        { a: 1, d: 'Variante : C:\\Temp\\x.dll', p: 'C:\\Temp\\x.dll' },
        { a: 1, d: 'Variante : C:\\Program Files\\Common Files\\upd.dll', p: 'C:\\Program Files\\Common Files\\upd.dll' },
        { a: 0, d: 'Legit : hook de l\'agent Sentinelle (build interne non signé)', p: 'C:\\Program Files\\Kerberos Labs\\Sentinelle\\sentinelle_hook.dll' },
        { a: 0, d: 'Legit : plugin réseau de l\'agent', p: 'C:\\Program Files\\Kerberos Labs\\Sentinelle\\plugins\\net.dll' },
      ],
    },
    c16: {
      title: 'R-021 · Beacon réseau', fields: ['Image', 'DestinationIp', 'DestinationPort'],
      start: WD.rules.find(r => r.id === 'R-021').text + '\nmatch:\nexclude:',
      tests: [
        { a: 1, d: 'APT : rundll32 → 185.62.190.44:8443 (40/h)', ev: { Image: 'C:\\Windows\\System32\\rundll32.exe', DestinationIp: '185.62.190.44', DestinationPort: '8443', count: 40 } },
        { a: 1, d: 'Variante lente : rundll32 → 91.215.85.12:443 (24/h)', ev: { Image: 'C:\\Windows\\System32\\rundll32.exe', DestinationIp: '91.215.85.12', DestinationPort: '443', count: 24 } },
        { a: 1, d: 'Variante : powershell → 185.62.190.45:80 (55/h)', ev: { Image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', DestinationIp: '185.62.190.45', DestinationPort: '80', count: 55 } },
        { a: 0, d: 'Legit : Windows Update (12/h)', ev: { Image: 'C:\\Windows\\System32\\svchost.exe', DestinationIp: '13.107.4.50', DestinationPort: '443', count: 12 } },
        { a: 0, d: 'Legit : Outlook (18/h)', ev: { Image: 'C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE', DestinationIp: '40.99.10.66', DestinationPort: '443', count: 18 } },
        { a: 0, d: 'Legit : Teams (600/h)', ev: { Image: 'C:\\Users\\l.martin\\AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe', DestinationIp: '52.112.103.20', DestinationPort: '443', count: 600 } },
      ],
    },
  };
  const drafts = {};
  R.editor = () => `<h1>Éditeur de règles</h1>
    <p class="muted">Modifie une règle puis clique sur « Rejouer ». Le moteur la teste sur les attaques connues et sur du trafic légitime. Il faut <b>tout détecter</b> avec <b>zéro faux positif</b>. Syntaxe : voir Documentation.</p>
    ${Object.entries(EDIT).map(([id, e]) => `<div class="card ed" data-id="${id}"><h3>${esc(e.title)}</h3>
      <div class="split"><textarea spellcheck="false">${esc(drafts[id] ?? e.start)}</textarea><div class="res"><p class="muted">Pas encore rejoué.</p></div></div>
      <div class="row"><button class="btn primary">Rejouer</button><button class="btn ghost">Réinitialiser</button></div></div>`).join('')}` + challengesHTML('editor');
  function bindEditor() {
    document.querySelectorAll('.ed').forEach(card => {
      const id = card.dataset.id, e = EDIT[id], ta = card.querySelector('textarea'), res = card.querySelector('.res');
      const [play, rst] = card.querySelectorAll('button');
      ta.oninput = () => (drafts[id] = ta.value);
      rst.onclick = () => { ta.value = e.start; drafts[id] = e.start; res.innerHTML = '<p class="muted">Réinitialisé.</p>'; };
      play.onclick = () => {
        let results;
        try {
          if (id === 'c15') {
            const ex = ta.value.split('\n').map(l => l.replace(/#.*$/, '').trim()).filter(Boolean);
            results = e.tests.map(t => ({ t, f: !ex.some(x => t.p.toLowerCase().startsWith(x.toLowerCase())) }));
          } else {
            const r = parseRule(ta.value, e.fields);
            if (id === 'c16' && r.threshold === null) throw new Error('Il manque la ligne threshold: count > N per 1h');
            results = e.tests.map(t => ({ t, f: fires(r, t.ev) }));
          }
        } catch (err) { res.innerHTML = `<p class="err">${esc(err.message)}</p>`; return; }
        const ok = results.every(x => !!x.f === !!x.t.a);
        res.innerHTML = results.map(x => {
          const good = !!x.f === !!x.t.a;
          const lab = x.t.a ? (x.f ? 'détectée' : 'RATÉE') : (x.f ? 'FAUX POSITIF' : 'ignoré');
          return `<div class="tr ${good ? 'g' : 'b'}"><span>${good ? '✔' : '✘'}</span> ${esc(x.t.d)} <b>${lab}</b></div>`;
        }).join('') + (ok ? `<p class="win">Règle validée ! Jeton : <code>${token(id)}</code></p>` : '');
      };
    });
  }

  R.quarantine = () => `<h1>Quarantaine</h1>
    <p class="muted">L'agent a mis en quarantaine un échantillon sur WKS-COMPTA-07 à 11:02. Il est stocké chiffré au format interne de Sentinelle.</p>
    <div class="card"><div class="rh"><b>Q-2026-11-27-0042</b> msupd.dll.sntq · ${D.quarantineHex.split(' ').length} octets</div>
    <pre class="pre hex">${D.quarantineHex.match(/.{1,48}/g).join('\n')}</pre>
    <div class="row"><button class="btn" id="cp">Copier le hex</button></div></div>` + challengesHTML('quarantine');
  function bindQuar() {
    $('#cp').onclick = () => { try { navigator.clipboard.writeText(D.quarantineHex); toast('Copié.', true); } catch (e) { toast('Copie impossible, sélectionne à la main.', false); } };
  }

  R.docs = () => `<h1>Documentation Sentinelle</h1>
    <div class="card doc"><h3>1. Syntaxe des règles</h3>
<pre class="pre">match:            # toutes les lignes doivent être vraies (ET)
  Champ opérateur valeur
exclude:          # une seule ligne vraie suffit à ignorer l'événement (OU)
  Champ opérateur valeur
threshold: count > N per 1h     # règles d'agrégation uniquement

Opérateurs : equals, startswith, endswith, contains   (alternatives séparées par |)
             in, notin                                (liste séparée par des virgules)
Comparaisons insensibles à la casse. # = commentaire.</pre>
    <p>Exemple : <code>SourceImage endswith \\cmd.exe | \\powershell.exe</code></p></div>
    <div class="card doc"><h3>2. Droits d'accès aux processus (GrantedAccess)</h3>
    <p><code>0x1000</code> PROCESS_QUERY_LIMITED_INFORMATION : lecture d'infos basiques, très courant.<br>
    <code>0x0010</code> PROCESS_VM_READ : lecture de la mémoire. Combiné : <code>0x1010</code>, <code>0x1410</code>.<br>
    <code>0x1fffff</code> PROCESS_ALL_ACCESS.<br>Lire la mémoire de LSASS = récupérer des identifiants.</p></div>
    <div class="card doc"><h3>3. Format de quarantaine .sntq</h3>
    <p>Octets 0–3 : signature ASCII <code>SNTQ</code>. Le reste : contenu d'origine chiffré par XOR avec une clé répétée.<br>
    La clé est propre à chaque tenant : ce sont <b>les deux premiers segments de l'ID du tenant, tiret compris</b> (ex. pour <code>ABC-12-…</code> la clé est <code>ABC-12</code>).<br>
    L'ID du tenant est affiché en bas du menu de la console.</p></div>
    <div class="card doc"><h3>4. Exclusions globales</h3>
    <p>Un chemin listé est ignoré par <b>tous</b> les moteurs (fichiers, chargement d'images, processus). Comparaison « commence par », insensible à la casse.</p></div>`;

  R.flags = () => {
    const n = Object.keys(solved).length;
    return `<h1>Drapeaux · ${n} / 18</h1>
    ${n === 18 ? '<div class="card win big">🛡️ Toutes les règles sont patchées. L\'APT BRUME ne passera plus. Bravo, analyste.</div>' : ''}
    <div class="flaggrid">${CH.map(c => `<div class="fl ${solved[c.id] ? 'ok' : ''}"><span class="num">${c.id.slice(1).padStart(2, '0')}</span>${esc(c.t)}<small>${PAGES.find(p => p[0] === c.p)[2]}</small></div>`).join('')}</div>
    <button class="btn ghost" id="wipe">Réinitialiser la progression</button>`;
  };
  function bindFlags() { $('#wipe').onclick = () => { if (confirm('Tout effacer ?')) { solved = {}; save(); score(); show('flags'); } }; }

  const BIND = { console: bindConsole, telemetry: bindTelemetry, lab: bindLab, editor: bindEditor, quarantine: bindQuar, flags: bindFlags };
  function show(p) {
    document.querySelectorAll('#nav a').forEach(a => a.classList.toggle('on', a.dataset.p === p));
    $('#main').innerHTML = R[p](); (BIND[p] || (() => {}))(); bindChals(); $('#main').scrollTop = 0;
    try { location.hash = p; } catch (e) {}
  }

  $('#nav').innerHTML = PAGES.map(([p, n, l]) => `<a href="#${p}" data-p="${p}"><span>${n}</span>${l}</a>`).join('');
  document.querySelectorAll('#nav a').forEach(a => a.onclick = e => { e.preventDefault(); show(a.dataset.p); });
  $('#start').onclick = () => { $('#intro').classList.add('hidden'); $('#app').classList.remove('hidden'); show(PAGES.some(p => p[0] === location.hash.slice(1)) ? location.hash.slice(1) : 'console'); };
  score();
})();
