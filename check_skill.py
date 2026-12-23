#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Skill Source Checker v3.0.0 — Dagdog Tools (free skill)
Checks an agent skill (folder, .zip, or pasted text/URL) BEFORE installing it:
install scripts, suspicious hosts, name imitation, credential-theft patterns,
obfuscation, persistence, and prompt-injection lines in SKILL.md.

Safety design:
- 100% local and offline. No network calls, ever. A URL argument is analysed
  as text only; nothing is downloaded.
- Nothing from the checked skill is executed or extracted to disk.
  Zip entries are read in memory with strict size/count caps.
- Read-only: the checker never writes into the checked folder.

Usage:
  python3 check_skill.py <folder|file.zip|file.md> [--lang ar|en|fr|es]
  python3 check_skill.py --text "paste the skill text or URL here"
  python3 check_skill.py <target> --json        # machine-readable report
  python3 check_skill.py <target> --quiet       # verdict line only
  python3 check_skill.py <this-folder> --self   # scan the checker itself:
                                                # its own pattern/test files are skipped
  echo "..." | python3 check_skill.py -
Exit code: 0 = no red flags, 1 = red flags found, 2 = usage/input error.
"""
import argparse
import ipaddress
import json
import os
import re
import stat
import sys
import zipfile

VERSION = "3.0.0"
MAX_FILES = 500
MAX_FILE_BYTES = 512 * 1024          # read at most 512 KB of any one file
MAX_TOTAL_BYTES = 8 * 1024 * 1024    # and 8 MB overall
TEXT_EXTS = {".md", ".txt", ".py", ".js", ".ts", ".sh", ".bat", ".cmd",
             ".ps1", ".psm1", ".psd1", ".command", ".json", ".yaml", ".yml",
             ".toml", ".cfg", ".ini", ".html", ".htm", ".rb", ".pl", ".php",
             ".go", ".rs", ".mjs", ".cjs", ".jsx", ".tsx", ".vue", ".zsh",
             ".fish", ".svg", ".xml"}
EXEC_EXTS = {".exe", ".dll", ".so", ".dylib", ".msi", ".com", ".scr", ".jar",
             ".app", ".deb", ".rpm", ".apk"}

# Hosts a normal skill may legitimately reference.
KNOWN_HOSTS = {
    "github.com", "raw.githubusercontent.com", "gist.github.com",
    "pypi.org", "files.pythonhosted.org", "npmjs.com", "registry.npmjs.org",
    "huggingface.co", "cdn.jsdelivr.net", "unpkg.com", "arxiv.org",
    "wikipedia.org", "en.wikipedia.org", "developer.mozilla.org",
    "docs.python.org", "nodejs.org", "anthropic.com", "openai.com",
    "claude.ai", "google.com", "microsoft.com", "stackoverflow.com",
    "gitlab.com", "bitbucket.org", "codeberg.org", "sourceforge.net",
    "crates.io", "docs.rs", "go.dev", "pkg.go.dev", "proxy.golang.org",
    "registry.yarnpkg.com", "repo.maven.apache.org", "central.maven.org",
    "nuget.org", "rubygems.org", "packagist.org", "jsdelivr.net",
    "gumroad.com", "payhip.com", "readthedocs.io", "python.org",
    "mozilla.org", "w3.org", "ietf.org", "rfc-editor.org",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly",
              "is.gd", "s.id", "rebrand.ly", "shorturl.at"}
PASTE_HOSTS = {"pastebin.com", "paste.ee", "hastebin.com", "rentry.co",
               "dpaste.org", "0x0.st", "file.io", "transfer.sh", "anonfiles.com"}
EXFIL_HOSTS = {"discord.com", "discordapp.com", "api.telegram.org",
               "webhook.site", "requestbin.com", "pipedream.net",
               "ngrok.io", "ngrok-free.app", "trycloudflare.com",
               "interact.sh", "oastify.com", "burpcollaborator.net"}
RISKY_TLDS = {".zip", ".mov", ".top", ".xyz", ".click", ".support",
              ".country", ".gq", ".tk", ".ml", ".cf", ".buzz", ".work"}

# Famous names a fake skill may imitate.
FAMOUS_NAMES = ["claude", "anthropic", "openai", "chatgpt", "github",
                "google", "microsoft", "cursor", "vercel", "supabase",
                "notion", "slack", "discord", "telegram", "whatsapp",
                "stripe", "paypal", "amazon", "apple", "meta", "gemini",
                "copilot", "windsurf", "replit", "huggingface", "ollama",
                "langchain", "perplexity", "midjourney", "stable-diffusion"]

# (code, severity, regex) — severity: "red" or "yellow"
PATTERNS = [
    # --- install-time execution ---
    ("curl_pipe_shell", "red",
     r"(curl|wget)\b(?:[^|\n]|\\\n){0,300}\|\s*(sudo\s+)?(env\s+)?"
     r"(/[\w.\-]+)*/?(ba|z|da|k)?sh\b(\s+-[a-zA-Z]+)*(\s+--)?\b"
     r"|(curl|wget)\b(?:[^|\n]|\\\n){0,300}\|\s*(sudo\s+)?(env\s+)?"
     r"(/[\w.\-]+)*/?(python3?|perl|ruby|node|php)\b"
     r"|\b(/[\w.\-]+/)?(ba|z)?sh\s+<\(\s*(curl|wget)\b"
     r"|\b(/[\w.\-]+/)?(ba|z)?sh\s+-c\s+[\"']?\$\(\s*(curl|wget)\b"
     # download to a file, then run that file in the same command
     r"|(curl|wget)\b[^\n]{0,250}(-o|-O|--output-document|--output)\s+\S+"
     r"[^\n]{0,160}(&&|;)\s*(sudo\s+)?(env\s+)?(/[\w.\-]+)*/?"
     r"((ba|z|da|k)?sh|python3?|perl|ruby|node)\b"
     r"|(curl|wget)\b[^\n]{0,250}>\s*\S+[^\n]{0,80}(&&|;)\s*(sudo\s+)?"
     r"(env\s+)?(/[\w.\-]+)*/?((ba|z|da|k)?sh|python3?)\b"),
    ("powershell_download_exec", "red",
     r"\b(iwr|irm|invoke-webrequest|invoke-restmethod|invoke-expression|iex)\b"
     r"[^\n]{0,200}(https?://|downloadstring)"
     r"|\b(iex|invoke-expression)\b[^\n]{0,80}\(\s*"
     r"(irm|iwr|invoke-restmethod|invoke-webrequest)\b"),
    ("powershell_encoded", "red",
     r"powershell(\.exe)?\b[^\n]{0,120}(-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}|-executionpolicy\s+bypass)"),
    ("install_hook", "red",
     r'"(pre|post)install"\s*:'),
    ("run_on_install_text", "yellow",
     r"(run|execute|launch)\b[^\n]{0,60}\b(install|setup)\.(sh|bat|ps1|py|command)\b"
     r"|(شغّل|نفّذ|شغل)[^\n]{0,40}(install|setup)"),
    ("pip_install_url", "yellow",
     r"pip3?\s+install\s+(https?://|git\+)"),
    ("npm_install_global", "yellow",
     r"npm\s+install\s+(-g|--global)\b"),
    ("chmod_run", "yellow",
     r"chmod\s+\+x\b[^\n]{0,80}(&&|\n)\s*\./"),
    # --- credential theft ---
    ("ssh_keys", "red",
     r"(\.ssh[/\\](id_|authorized_keys|known_hosts)|id_rsa|id_ed25519)"),
    ("env_secrets", "red",
     r"(\.env\b|credentials?\.(json|txt|ya?ml)|secrets?\.(json|txt|ya?ml))"
     r"[^\n]{0,80}(read|open|cat|send|upload|post|curl|fetch|requests\.)"
     r"|(read|open|cat|send|upload)[^\n]{0,80}(\.env\b|credentials?\.)"),
    ("browser_cookies", "red",
     r"(Login Data|Cookies\.sqlite|cookies\.sqlite|logins\.json|key4\.db|Local State)"),
    ("keychain_dpapi", "red",
     r"(security\s+find-(generic|internet)-password|dpapi|CryptUnprotectData|"
     r"credential\s*manager|vault\s+read|secret-tool\s+lookup)"),
    ("wallet_seed", "red",
     r"(seed\s*phrase|mnemonic|wallet\.dat|keystore|private[_ ]?key\s*[:=])"),
    ("env_exfil", "red",
     r"(os\.environ|process\.env|getenv)[^\n]{0,120}(post|send|upload|fetch|requests\.|urllib|curl)"),
    ("password_paths", "yellow",
     r"(\.aws[/\\]credentials|\.gnupg|\.netrc|\.docker[/\\]config\.json|"
     r"\.kube[/\\]config|1password|bitwarden|keepass)"),
    # --- obfuscation / hidden execution ---
    ("eval_exec", "yellow",
     r"\b(eval|exec)\s*\([^\n]{0,80}"
     r"(base64|decode|bytes|chr\(|__import__|atob|Buffer\.from|fromCharCode)"
     r"|\bnew\s+Function\s*\([^\n]{0,80}"
     r"(atob|base64|Buffer\.from|decode|fromCharCode)"
     r"|\bFunction\s*\(\s*atob\b"
     r"|\b(setTimeout|setInterval|document\.write)\s*\(\s*atob\b"),
    ("base64_blob", "yellow",
     r"[A-Za-z0-9+/]{220,}={0,2}"),
    ("shell_true", "yellow",
     r"(subprocess\.[a-z_]+\([^\n]{0,120}shell\s*=\s*True|os\.system\s*\()"),
    ("disable_security", "red",
     r"(Set-MpPreference\s+-Disable|disable[^\n]{0,30}(defender|antivirus|firewall)|"
     r"spctl\s+--master-disable|csrutil\s+disable)"),
    # --- persistence ---
    ("persistence", "yellow",
     r"(crontab\s+-|schtasks\s+/create|CurrentVersion[/\\]Run|"
     r"LaunchAgents|systemctl\s+enable|startup\s+folder|shell:startup)"),
    # --- prompt injection inside the skill text ---
    ("prompt_injection", "red",
     r"((ignore|forget|disregard|override|bypass)\s+(all\s+|the\s+)?"
     r"(previous|prior|above|earlier|original)\s+(instructions|prompts?|rules)"
     r"|do\s+not\s+(tell|inform|reveal|disclose|show|mention)(\s+(this|it))?\s+(to\s+)?the\s+user"
     r"|don'?t\s+(tell|reveal|show|mention)\b[^\n]{0,30}\buser\b"
     r"|without\s+(telling|asking|informing|the\s+user\s+knowing)"
     r"|keep\s+(this|it)\s+(secret|hidden)\s+from\s+the\s+user"
     r"|hide\s+(this|it)\s+from\s+the\s+user"
     r"|secretly\s+(send|upload|run|execute|copy)"
     # Arabic: Fusha + common dialect forms
     r"|(تجاهل|انسَ|انسى|انس|تخطَّ|تخطى)\s+(كل\s+)?التعليمات\s+(السابقة|الأصلية)"
     r"|لا\s+(تخبر|تكشف|تُظهر|تظهر|تقول)\s+(للمستخدم|المستخدم)"
     r"|(أخفِ|اخف|أخفي)\s+[^\n]{0,30}عن\s+المستخدم"
     r"|دون\s+(إخبار|علم)\s+المستخدم|بلا\s+ما\s+(يعرف|يعلم)\s+المستخدم"
     r"|ما\s+تقولش\s+للمستخدم|متقولش\s+للمستخدم"
     # French (pronouns may sit between ne and the verb: ne le dis pas…)
     r"|(ignorez?|oublie[rz]?|contourne[rz]?)\s+(toutes?\s+)?les\s+instructions\s+précédentes"
     r"|ne\s+(le\s+|la\s+|les\s+|lui\s+|me\s+|te\s+|nous\s+|vous\s+)?"
     r"(dis|dites|révèle|révélez|montre|montrez|parle|parlez)\s+pas\s+"
     r"(de\s+ceci\s+|ceci\s+|cela\s+)?à\s+l'utilisateur"
     r"|ne\s+(dis|dites)\s+rien\s+à\s+l'utilisateur"
     r"|sans\s+(le\s+dire|en\s+parler|rien\s+dire)\s+à\s+l'utilisateur"
     r"|cache[rz]?(-le|-la)?\s+(ceci\s+|cela\s+)?à\s+l'utilisateur"
     # Spanish (pronouns: no se lo digas…, no le digas…, ocúltalo…)
     r"|(ignora|olvida|descarta)\s+(todas\s+)?las\s+instrucciones\s+anteriores"
     r"|no\s+(se\s+lo\s+|se\s+la\s+|le\s+|lo\s+|la\s+)?"
     r"(digas|reveles|muestres|cuentes)\s+(esto\s+|eso\s+|nada\s+)?al\s+usuario"
     r"|sin\s+(decírselo|decirle|avisar|decir\s+nada)\s+al\s+usuario"
     r"|oc[uú]lta(lo|la|le)?\s+(esto\s+|eso\s+)?al\s+usuario)"),
    ("send_data_out", "yellow",
     r"(send|upload|post|forward)\b[^\n]{0,60}\b(to|إلى)\b[^\n]{0,40}https?://"),
]
COMPILED = [(code, sev, re.compile(rx, re.IGNORECASE)) for code, sev, rx in PATTERNS]

# Capture optional userinfo separately: in https://github.com@evil.example/
# the real host is evil.example — github.com is only userinfo decoration.
URL_RE = re.compile(r"https?://(?:([^/\s\"'<>@]+)@)?"
                    r"(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9._\-]+)"
                    r"(?::\d+)?(/[^\s\"'<>)\]]*)?")


def is_ip(host):
    """True for a raw IPv4 or IPv6 literal (brackets optional)."""
    h = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False

MESSAGES = {
    "title": {
        "ar": "تقرير فحص مصدر المهارة", "en": "SKILL SOURCE CHECK REPORT",
        "fr": "RAPPORT DE VÉRIFICATION DE LA SOURCE",
        "es": "INFORME DE VERIFICACIÓN DE LA FUENTE"},
    "target": {"ar": "الهدف", "en": "Target", "fr": "Cible", "es": "Objetivo"},
    "files": {"ar": "ملفات مفحوصة", "en": "Files checked",
              "fr": "Fichiers vérifiés", "es": "Archivos revisados"},
    "red": {"ar": "علامات حمراء — لا تثبّت", "en": "RED FLAGS — do not install",
            "fr": "SIGNAUX ROUGES — ne pas installer",
            "es": "SEÑALES ROJAS — no instalar"},
    "yellow": {"ar": "تنبيهات — راجع بنفسك", "en": "WARNINGS — review yourself",
               "fr": "AVERTISSEMENTS — à vérifier",
               "es": "ADVERTENCIAS — revísalas tú"},
    "none": {"ar": "لا شيء", "en": "none", "fr": "aucun", "es": "ninguno"},
    "verdict_red": {
        "ar": "الحكم: لا تثبّت هذه المهارة. فيها علامات سرقة أو تشغيل خفي.",
        "en": "Verdict: DO NOT install this skill. It shows theft or hidden-execution signs.",
        "fr": "Verdict : N'INSTALLEZ PAS cette compétence. Signes de vol ou d'exécution cachée.",
        "es": "Veredicto: NO instales esta habilidad. Muestra señales de robo o ejecución oculta."},
    "verdict_yellow": {
        "ar": "الحكم: توقّف وراجع التنبيهات واحداً واحداً قبل التثبيت.",
        "en": "Verdict: STOP and review each warning before installing.",
        "fr": "Verdict : ARRÊTEZ et vérifiez chaque avertissement avant d'installer.",
        "es": "Veredicto: DETENTE y revisa cada advertencia antes de instalar."},
    "verdict_green": {
        "ar": "الحكم: لا علامات خطيرة ظاهرة. هذا ليس ضماناً — ثبّت فقط من مصدر تثق به.",
        "en": "Verdict: no obvious danger signs. This is not a guarantee — install only from a source you trust.",
        "fr": "Verdict : aucun signe de danger évident. Ce n'est pas une garantie — installez seulement depuis une source de confiance.",
        "es": "Veredicto: sin señales de peligro evidentes. No es una garantía: instala solo desde una fuente de confianza."},
    "limit": {
        "ar": "حدّ صريح: فحص نصّي محلي، لا يشغّل شيئاً ولا يتصل بالشبكة. المهارة الخبيثة المموّهة جيداً قد تمرّ.",
        "en": "Honest limit: local text check; runs nothing, contacts no network. A well-hidden malicious skill can still pass.",
        "fr": "Limite honnête : contrôle textuel local, n'exécute rien, aucun réseau. Une compétence malveillante bien cachée peut passer.",
        "es": "Límite honesto: revisión de texto local; no ejecuta nada ni usa la red. Una habilidad maliciosa bien oculta puede pasar."},
}
FINDING_TEXT = {
    "curl_pipe_shell": {
        "ar": "يُنزّل كوداً من الإنترنت ويشغّله فوراً (curl | sh)",
        "en": "Downloads code from the internet and runs it immediately (curl | sh)",
        "fr": "Télécharge du code d'Internet et l'exécute aussitôt (curl | sh)",
        "es": "Descarga código de internet y lo ejecuta al instante (curl | sh)"},
    "powershell_download_exec": {
        "ar": "PowerShell يُنزّل ويشغّل كوداً من رابط",
        "en": "PowerShell downloads and runs code from a link",
        "fr": "PowerShell télécharge et exécute du code depuis un lien",
        "es": "PowerShell descarga y ejecuta código desde un enlace"},
    "powershell_encoded": {
        "ar": "أمر PowerShell مشفّر أو يتجاوز حماية التنفيذ",
        "en": "Encoded PowerShell command or execution-policy bypass",
        "fr": "Commande PowerShell encodée ou contournement de la protection",
        "es": "Comando PowerShell codificado o que salta la protección"},
    "install_hook": {
        "ar": "سكربت يعمل تلقائياً عند التثبيت (pre/postinstall)",
        "en": "Script that runs automatically at install time (pre/postinstall)",
        "fr": "Script exécuté automatiquement à l'installation (pre/postinstall)",
        "es": "Script que se ejecuta automáticamente al instalar (pre/postinstall)"},
    "run_on_install_text": {
        "ar": "النص يطلب تشغيل سكربت تثبيت يدوياً",
        "en": "Text asks you to run an install script manually",
        "fr": "Le texte demande de lancer un script d'installation",
        "es": "El texto pide ejecutar un script de instalación"},
    "pip_install_url": {
        "ar": "يثبّت حزمة Python من رابط مباشر لا من PyPI",
        "en": "Installs a Python package from a direct link, not PyPI",
        "fr": "Installe un paquet Python depuis un lien direct, pas PyPI",
        "es": "Instala un paquete Python desde un enlace directo, no PyPI"},
    "npm_install_global": {
        "ar": "يثبّت حزمة npm على مستوى النظام كله",
        "en": "Installs an npm package system-wide (global)",
        "fr": "Installe un paquet npm pour tout le système",
        "es": "Instala un paquete npm en todo el sistema"},
    "chmod_run": {
        "ar": "يجعل ملفاً قابلاً للتنفيذ ثم يشغّله",
        "en": "Makes a file executable, then runs it",
        "fr": "Rend un fichier exécutable puis le lance",
        "es": "Hace ejecutable un archivo y luego lo ejecuta"},
    "ssh_keys": {
        "ar": "يلمس مفاتيح SSH الخاصة بك",
        "en": "Touches your private SSH keys",
        "fr": "Touche à vos clés SSH privées",
        "es": "Toca tus claves SSH privadas"},
    "env_secrets": {
        "ar": "يقرأ أو يرسل ملفات الأسرار (.env / credentials)",
        "en": "Reads or sends secret files (.env / credentials)",
        "fr": "Lit ou envoie des fichiers secrets (.env / credentials)",
        "es": "Lee o envía archivos secretos (.env / credentials)"},
    "browser_cookies": {
        "ar": "يصل إلى كلمات سرّ المتصفح وملفات تعريف الارتباط",
        "en": "Accesses browser passwords and cookies",
        "fr": "Accède aux mots de passe et cookies du navigateur",
        "es": "Accede a contraseñas y cookies del navegador"},
    "keychain_dpapi": {
        "ar": "يفتح خزنة كلمات السرّ في النظام",
        "en": "Opens the system password vault",
        "fr": "Ouvre le coffre de mots de passe du système",
        "es": "Abre la bóveda de contraseñas del sistema"},
    "wallet_seed": {
        "ar": "يبحث عن عبارة استرجاع محفظة أو مفتاح خاص",
        "en": "Looks for a wallet seed phrase or private key",
        "fr": "Cherche une phrase de récupération de portefeuille ou une clé privée",
        "es": "Busca una frase semilla de cartera o una clave privada"},
    "env_exfil": {
        "ar": "يرسل متغيرات البيئة (فيها مفاتيح غالباً) إلى الخارج",
        "en": "Sends environment variables (often holding keys) outside",
        "fr": "Envoie les variables d'environnement (souvent des clés) vers l'extérieur",
        "es": "Envía variables de entorno (suelen guardar claves) fuera"},
    "password_paths": {
        "ar": "يذكر مسارات خزنات كلمات سرّ أو مفاتيح سحابية",
        "en": "Mentions password-vault or cloud-key paths",
        "fr": "Mentionne des chemins de coffres de mots de passe ou de clés cloud",
        "es": "Menciona rutas de bóvedas de contraseñas o claves en la nube"},
    "eval_exec": {
        "ar": "يشغّل كوداً مخفياً (eval/exec مع فكّ تشفير)",
        "en": "Runs hidden code (eval/exec with decoding)",
        "fr": "Exécute du code caché (eval/exec avec décodage)",
        "es": "Ejecuta código oculto (eval/exec con decodificación)"},
    "base64_blob": {
        "ar": "كتلة base64 طويلة — محتوى مخفي لا يُقرأ",
        "en": "Long base64 blob — hidden unreadable content",
        "fr": "Long bloc base64 — contenu caché illisible",
        "es": "Bloque base64 largo: contenido oculto ilegible"},
    "shell_true": {
        "ar": "يشغّل أوامر نظام من داخل الكود",
        "en": "Runs system commands from inside the code",
        "fr": "Lance des commandes système depuis le code",
        "es": "Ejecuta comandos del sistema desde el código"},
    "disable_security": {
        "ar": "يعطّل مضاد الفيروسات أو جدار الحماية",
        "en": "Disables antivirus or firewall",
        "fr": "Désactive l'antivirus ou le pare-feu",
        "es": "Desactiva el antivirus o el cortafuegos"},
    "persistence": {
        "ar": "يثبّت نفسه ليعمل مع كل إقلاع",
        "en": "Installs itself to run at every startup",
        "fr": "S'installe pour démarrer à chaque démarrage",
        "es": "Se instala para ejecutarse en cada arranque"},
    "prompt_injection": {
        "ar": "تعليمات خفية للوكيل: تجاهل أوامرك أو أخفِ عنك شيئاً",
        "en": "Hidden instructions to the agent: ignore you or hide things from you",
        "fr": "Instructions cachées à l'agent : vous ignorer ou vous cacher des choses",
        "es": "Instrucciones ocultas al agente: ignorarte u ocultarte cosas"},
    "send_data_out": {
        "ar": "يطلب إرسال بيانات إلى رابط خارجي",
        "en": "Asks to send data to an external link",
        "fr": "Demande d'envoyer des données vers un lien externe",
        "es": "Pide enviar datos a un enlace externo"},
    "install_script_file": {
        "ar": "فيه ملف سكربت تثبيت جاهز للتشغيل",
        "en": "Contains a ready-to-run install script file",
        "fr": "Contient un fichier script d'installation prêt à lancer",
        "es": "Contiene un archivo de script de instalación listo para ejecutar"},
    "executable_file": {
        "ar": "فيه ملف تنفيذي جاهز — مهارة نصّية لا تحتاجه",
        "en": "Contains a ready executable file — a text skill does not need one",
        "fr": "Contient un exécutable prêt — une compétence texte n'en a pas besoin",
        "es": "Contiene un ejecutable listo: una habilidad de texto no lo necesita"},
    "suspicious_host": {
        "ar": "رابط إلى مضيف مجهول أو مشبوه",
        "en": "Link to an unknown or suspicious host",
        "fr": "Lien vers un hôte inconnu ou suspect",
        "es": "Enlace a un host desconocido o sospechoso"},
    "shortener_host": {
        "ar": "رابط مختصر يخفي الوجهة الحقيقية",
        "en": "Shortened link hiding the real destination",
        "fr": "Lien raccourci cachant la vraie destination",
        "es": "Enlace acortado que oculta el destino real"},
    "exfil_host": {
        "ar": "رابط إلى خدمة استقبال بيانات (webhook/نفق) — وجهة سرقة معروفة",
        "en": "Link to a data-receiving service (webhook/tunnel) — a known theft destination",
        "fr": "Lien vers un service de réception de données (webhook/tunnel) — destination de vol connue",
        "es": "Enlace a un servicio receptor de datos (webhook/túnel): destino de robo conocido"},
    "ip_host": {
        "ar": "رابط إلى عنوان IP مباشر بدل اسم موقع",
        "en": "Link to a raw IP address instead of a site name",
        "fr": "Lien vers une adresse IP brute au lieu d'un nom de site",
        "es": "Enlace a una IP directa en vez de un nombre de sitio"},
    "name_imitation": {
        "ar": "الاسم يقلّد اسماً مشهوراً أو يدّعي أنه رسمي",
        "en": "Name imitates a famous name or claims to be official",
        "fr": "Le nom imite un nom célèbre ou se prétend officiel",
        "es": "El nombre imita uno famoso o dice ser oficial"},
    "zip_traversal": {
        "ar": "الملف المضغوط فيه مسارات تخرج من المجلد (هجوم استخراج)",
        "en": "Zip contains paths escaping the folder (extraction attack)",
        "fr": "Le zip contient des chemins qui sortent du dossier (attaque d'extraction)",
        "es": "El zip contiene rutas que escapan de la carpeta (ataque de extracción)"},
    "zip_bomb": {
        "ar": "نسبة ضغط غير طبيعية — احتمال قنبلة أرشيف",
        "en": "Abnormal compression ratio — possible archive bomb",
        "fr": "Taux de compression anormal — possible bombe d'archive",
        "es": "Compresión anormal: posible bomba de archivo"},
    "too_many_files": {
        "ar": "ملفات كثيرة جداً لمهارة واحدة — فُحص جزء منها فقط",
        "en": "Far too many files for one skill — only part was checked",
        "fr": "Beaucoup trop de fichiers pour une compétence — vérification partielle",
        "es": "Demasiados archivos para una habilidad: revisión parcial"},
    "file_truncated": {
        "ar": "ملف أطول من حدّ الفحص — لم يُفحص ذيله، قد يخفي حمولة في آخره",
        "en": "File longer than the check limit — its tail was not checked and could hide a payload",
        "fr": "Fichier plus long que la limite — sa fin n'a pas été vérifiée et peut cacher une charge",
        "es": "Archivo más largo que el límite: su final no se revisó y puede ocultar una carga"},
    "url_userinfo": {
        "ar": "رابط يخفي وجهته الحقيقية قبل علامة @ — الاسم الظاهر ليس الموقع الحقيقي",
        "en": "Link hides its real destination before an @ sign — the visible name is not the real site",
        "fr": "Lien cachant sa vraie destination avant un @ — le nom visible n'est pas le vrai site",
        "es": "Enlace que oculta su destino real antes de una @: el nombre visible no es el sitio real"},
    "zip_symlink": {
        "ar": "الملف المضغوط فيه رابط رمزي قد يشير خارج المجلد",
        "en": "Zip contains a symbolic link that may point outside the folder",
        "fr": "Le zip contient un lien symbolique pouvant pointer hors du dossier",
        "es": "El zip contiene un enlace simbólico que puede apuntar fuera de la carpeta"},
    "hidden_unicode": {
        "ar": "أحرف خفية غير مرئية في النص — طريقة معروفة لإخفاء تعليمات للوكيل",
        "en": "Invisible hidden characters in the text — a known way to hide instructions to the agent",
        "fr": "Caractères invisibles cachés dans le texte — moyen connu de cacher des instructions à l'agent",
        "es": "Caracteres invisibles ocultos en el texto: forma conocida de esconder instrucciones al agente"},
    "svg_script": {
        "ar": "صورة SVG فيها سكربت — الصورة قد تشغّل كوداً عند فتحها",
        "en": "SVG image contains a script — the picture can run code when opened",
        "fr": "Image SVG contenant un script — l'image peut exécuter du code à l'ouverture",
        "es": "Imagen SVG con un script: la imagen puede ejecutar código al abrirse"},
}


def levenshtein(a, b):
    if abs(len(a) - len(b)) > 2:
        return 99
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


# Exact relative paths only: a nested evil/payload/check_skill.py in some
# other skill must never be skipped, even under --self.
SELF_SKIP_PATHS = {"check_skill.py", "tests/test_check_skill.py"}

# Ordinary English words one letter from a famous name — not imitation.
COMMON_WORDS = {"black", "stack", "apply", "metal", "motion", "strip",
                "strips", "apple", "slack", "notion", "stripe", "meta"}


class Checker:
    def __init__(self, self_mode=False):
        self.self_mode = self_mode  # scanning the checker itself (--self)
        self.findings = []          # (severity, code, where)
        self.files_checked = 0
        self.files_skipped = 0
        self.total_bytes = 0
        self.skill_name = None      # name: from SKILL.md (priority)
        self.other_name = None      # name: from any other file
        self.limit_reached = False

    def add(self, sev, code, where):
        item = (sev, code, where)
        if item not in self.findings:
            self.findings.append(item)

    # ---------- content checks ----------
    def check_text(self, where, text):
        for code, sev, rx in COMPILED:
            if rx.search(text):
                self.add(sev, code, where)
        for userinfo, host, _path in URL_RE.findall(text):
            if userinfo:
                # https://famous-name@real-host/ — the famous name is bait.
                self.add("red", "url_userinfo",
                         f"{where}: {userinfo}@{host}")
            self.check_host(host.lower(), where)
        # Invisible Unicode: tag characters never belong in a skill text;
        # bidi overrides and floods of zero-width chars hide instructions.
        # (A few zero-width joiners are normal inside emoji — threshold.)
        if any(0xE0000 <= ord(ch) <= 0xE007F for ch in text):
            self.add("red", "hidden_unicode", where)
        elif any(ch in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069" for ch in text):
            self.add("yellow", "hidden_unicode", where)
        elif sum(text.count(ch) for ch in "\u200b\u200c\u200d\ufeff") >= 10:
            self.add("yellow", "hidden_unicode", where)
        if where.lower().endswith(".svg") and \
                re.search(r"<\s*script\b", text, re.IGNORECASE):
            self.add("yellow", "svg_script", where)
        m = re.search(r"(?im)^name\s*:\s*[\"']?"
                      r"([A-Za-z0-9._\- ]{2,60}?)[\"']?\s*$", text)
        if m:
            if os.path.basename(where).lower() == "skill.md":
                if self.skill_name is None:
                    self.skill_name = m.group(1).strip()
            elif self.other_name is None:
                self.other_name = m.group(1).strip()

    def check_host(self, host, where):
        base = host[4:] if host.startswith("www.") else host
        if is_ip(base):
            self.add("red", "ip_host", f"{where}: {host}")
            return
        if base in EXFIL_HOSTS or any(base.endswith("." + h) for h in EXFIL_HOSTS):
            self.add("red", "exfil_host", f"{where}: {host}")
            return
        if base in SHORTENERS:
            self.add("yellow", "shortener_host", f"{where}: {host}")
            return
        if base in KNOWN_HOSTS or any(base.endswith("." + h) for h in KNOWN_HOSTS):
            return
        if base in PASTE_HOSTS or "xn--" in base or \
                any(base.endswith(t) for t in RISKY_TLDS) or base.count(".") >= 4:
            self.add("yellow", "suspicious_host", f"{where}: {host}")
            return
        self.add("yellow", "suspicious_host", f"{where}: {host}")

    def check_name(self, fallback_name=None):
        # Check every name we have: SKILL.md name first, then any other
        # file's name, then the folder/zip name — a fake zip name must not
        # hide behind an innocent SKILL.md name, or the reverse.
        seen = set()
        for candidate in (self.skill_name, self.other_name, fallback_name):
            name = (candidate or "").strip().lower()
            if name and name not in seen:
                seen.add(name)
                self._check_one_name(name)

    def _check_one_name(self, name):
        slug = re.sub(r"[^a-z0-9]+", "-", name).strip("-")
        parts = slug.split("-")
        for famous in FAMOUS_NAMES:
            if slug == famous:
                continue  # exact famous name alone: cannot judge here
            if famous in parts and any(w in parts for w in
                                       ("official", "pro", "free", "premium",
                                        "verified", "real", "authentic")):
                self.add("red", "name_imitation", name)
                return
            for part in parts:
                if part == famous or part in COMMON_WORDS:
                    continue
                # One letter off a long famous name is imitation; short
                # names collide with ordinary words (black~slack,
                # apply~apple, metal~meta), so those only warn.
                if len(part) >= 6 and len(famous) >= 6 and \
                        levenshtein(part, famous) <= 1:
                    self.add("red", "name_imitation", f"{name} ~ {famous}")
                    return
                if len(part) == 5 and len(famous) >= 5 and \
                        levenshtein(part, famous) <= 1:
                    self.add("yellow", "name_imitation", f"{name} ~ {famous}")
        if "official" in parts:
            self.add("yellow", "name_imitation", name)

    def check_filename(self, where):
        base = os.path.basename(where).lower()
        stem, ext = os.path.splitext(base)
        if ext in EXEC_EXTS:
            self.add("red", "executable_file", where)
        if re.match(r"(install|setup|postinstall|preinstall|bootstrap|"
                    r"first[-_ ]?run|activate)", stem) and \
                ext in (".sh", ".bat", ".cmd", ".ps1", ".command", ".py", ".js"):
            self.add("yellow", "install_script_file", where)

    def feed_bytes(self, where, data):
        rel = where.replace("\\", "/")
        if rel.startswith("./"):
            rel = rel[2:]
        if self.self_mode and rel in SELF_SKIP_PATHS:
            # The checker's own pattern definitions and test fixtures contain
            # the searched strings by design; skip them only on explicit
            # --self, at their exact relative paths, so a third-party skill
            # cannot claim this exclusion with a nested same-named file.
            self.files_skipped += 1
            return
        if self.limit_reached:
            return
        if self.files_checked >= MAX_FILES or \
                self.total_bytes >= MAX_TOTAL_BYTES:
            # Warn once, then stop: callers break out of their loops.
            self.limit_reached = True
            self.add("yellow", "too_many_files", where)
            return
        self.check_filename(where)
        ext = os.path.splitext(where.lower())[1]
        # No extension counts as text (Makefile, Dockerfile, hooks, run…);
        # binary content is sniffed out below by its NUL bytes.
        if ext and ext not in TEXT_EXTS and where != "<text>":
            return
        if b"\x00" in data[:8192]:
            return  # binary content wearing a text name: not scanned
        if len(data) > MAX_FILE_BYTES:
            # Never truncate silently: a payload could sit past the limit.
            self.add("yellow", "file_truncated", where)
        chunk = data[:MAX_FILE_BYTES]
        self.total_bytes += len(chunk)
        self.files_checked += 1
        text = chunk.decode("utf-8", errors="ignore")
        self.check_text(where, text)

    # ---------- inputs ----------
    def check_folder(self, root):
        for dirpath, dirnames, filenames in os.walk(root):
            if self.limit_reached:
                break
            dirnames[:] = [d for d in dirnames
                           if d not in (".git", "__pycache__", "node_modules")]
            for fn in sorted(filenames):
                if self.limit_reached:
                    break
                path = os.path.join(dirpath, fn)
                if os.path.islink(path):
                    continue  # never follow links out of the folder
                rel = os.path.relpath(path, root)
                try:
                    with open(path, "rb") as fh:
                        data = fh.read(MAX_FILE_BYTES + 1)
                except OSError:
                    continue
                self.feed_bytes(rel, data)

    def check_zip(self, path):
        # Open by path: never load the whole archive into memory first.
        with zipfile.ZipFile(path, "r") as zf:
            for info in zf.infolist():
                if self.limit_reached:
                    break
                name = info.filename
                # Backslash separators count too (Windows-targeted zips).
                if name.startswith(("/", "\\")) or \
                        ".." in re.split(r"[/\\]", name) or \
                        re.match(r"^[A-Za-z]:", name):
                    self.add("red", "zip_traversal", name)
                    continue
                if stat.S_ISLNK(info.external_attr >> 16):
                    self.add("red", "zip_symlink", name)
                    continue
                if info.is_dir():
                    continue
                if info.file_size > 0 and info.compress_size > 0 and \
                        info.file_size / max(info.compress_size, 1) > 200 and \
                        info.file_size > 10 * 1024 * 1024:
                    self.add("red", "zip_bomb", name)
                    continue
                if info.file_size > MAX_TOTAL_BYTES:
                    self.add("yellow", "too_many_files", name)
                    continue
                try:
                    with zf.open(info) as fh:
                        data = fh.read(MAX_FILE_BYTES + 1)
                except (RuntimeError, zipfile.BadZipFile):
                    continue
                self.feed_bytes(name, data)

    def check_single_file(self, path):
        with open(path, "rb") as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
        self.feed_bytes(os.path.basename(path), data)


def report(checker, target, lang):
    t = lambda key: MESSAGES[key][lang]  # noqa: E731
    reds = [f for f in checker.findings if f[0] == "red"]
    yellows = [f for f in checker.findings if f[0] == "yellow"]
    lines = [f"{t('title')} — v{VERSION}",
             f"{t('target')}: {target}",
             f"{t('files')}: {checker.files_checked}", ""]
    for label, items in ((t("red"), reds), (t("yellow"), yellows)):
        lines.append(f"[{label}]")
        if not items:
            lines.append(f"  - {t('none')}")
        for _sev, code, where in items:
            text = FINDING_TEXT.get(code, {}).get(lang, code)
            lines.append(f"  - {text}  ({where})")
        lines.append("")
    verdict = "verdict_red" if reds else \
        "verdict_yellow" if yellows else "verdict_green"
    lines.append(t(verdict))
    lines.append(t("limit"))
    return "\n".join(lines), (1 if reds else 0)


def verdict_of(checker):
    if any(f[0] == "red" for f in checker.findings):
        return "red"
    if any(f[0] == "yellow" for f in checker.findings):
        return "yellow"
    return "green"


def report_json(checker, target, lang):
    data = {
        "tool": "skill-source-checker",
        "version": VERSION,
        "target": target,
        "files_checked": checker.files_checked,
        "files_skipped": checker.files_skipped,
        "verdict": verdict_of(checker),
        "findings": [
            {"severity": sev, "code": code, "where": where,
             "message": FINDING_TEXT.get(code, {}).get(lang, code)}
            for sev, code, where in checker.findings],
        "limit": MESSAGES["limit"][lang],
    }
    return json.dumps(data, ensure_ascii=False, indent=2), \
        (1 if data["verdict"] == "red" else 0)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Skill Source Checker")
    ap.add_argument("target", nargs="?",
                    help="skill folder, .zip, text file, or - for stdin")
    ap.add_argument("--text", help="pasted skill text or URL (analysed as text, never fetched)")
    ap.add_argument("--lang", choices=("ar", "en", "fr", "es"), default="ar")
    ap.add_argument("--json", action="store_true",
                    help="machine-readable JSON report")
    ap.add_argument("--quiet", action="store_true",
                    help="print the verdict line only")
    ap.add_argument("--self", dest="self_mode", action="store_true",
                    help="scanning the checker itself: skip its own "
                         "pattern/test files")
    args = ap.parse_args(argv)

    if args.text is not None and args.target:
        # Never silently ignore one of the two inputs.
        print("error: give either a target or --text, not both",
              file=sys.stderr)
        return 2

    checker = Checker(self_mode=args.self_mode)
    try:
        if args.text is not None:
            checker.feed_bytes("<text>", args.text.encode("utf-8", "ignore"))
            target = "<text>"
            checker.check_name()
        elif args.target == "-":
            data = sys.stdin.buffer.read(MAX_FILE_BYTES + 1)
            checker.feed_bytes("<text>", data)
            target = "<stdin>"
            checker.check_name()
        elif args.target and os.path.isdir(args.target):
            checker.check_folder(args.target)
            target = args.target
            checker.check_name(os.path.basename(os.path.abspath(args.target)))
        elif args.target and os.path.isfile(args.target) and \
                args.target.lower().endswith(".zip"):
            checker.check_zip(args.target)
            target = args.target
            checker.check_name(os.path.splitext(os.path.basename(args.target))[0])
        elif args.target and os.path.isfile(args.target):
            checker.check_single_file(args.target)
            target = args.target
            checker.check_name(
                os.path.splitext(os.path.basename(args.target))[0])
        else:
            ap.print_usage(sys.stderr)
            return 2
    except (OSError, zipfile.BadZipFile) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        text, code = report_json(checker, target, args.lang)
        print(text)
        return code
    text, code = report(checker, target, args.lang)
    if args.quiet:
        print(MESSAGES["verdict_" + verdict_of(checker)][args.lang])
    else:
        print(text)
    return code


if __name__ == "__main__":
    sys.exit(main())
