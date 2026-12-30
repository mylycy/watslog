#!/usr/bin/env python3
"""watslog: reads an Apache/Nginx access log and shows what happened in it, line by line.

    watslog access.log                    full report (same as "watslog report access.log")
    watslog ip 10.0.0.5 access.log        one address, request by request
    watslog path /admin access.log        one folder or page: who touched it and how
    watslog secrets access.log            only passwords, tokens and personal data in URLs
    watslog qa tests.csv access.log       QA mode: what the log showed about your tests
    watslog pdf access.log                the report as a PDF, ready to share
    watslog help ip                       help for one command

It only reads the file. It never touches the network and never changes the log.
To add a command, write a function with @command near the end of this file.
"""

import argparse
import csv
import gzip
import hashlib
import os
import re
import shlex
import sys
import unicodedata
import zlib
from bisect import bisect_left
from collections import Counter, defaultdict, deque, namedtuple
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from urllib.parse import unquote, unquote_plus

if sys.version_info < (3, 9):
    sys.exit("watslog needs Python 3.9 or newer.")

NAME = "watslog"
VERSION = "0.12"

# ---------------------------------------------------------------- rule limits
# Change these if the tool reports too much or too little.
SCAN_WINDOW = 60             # seconds
SCAN_MEDIUM = 20             # different paths with 404/403 in the whole log
SCAN_SLOW_WINDOW = 3600      # seconds; broken links found over a whole day are not a scan
SCAN_HIGH = 50               # different paths with errors inside the window
LOGIN_WINDOW = 300           # seconds
LOGIN_LEVELS = [(20, "VERY HIGH"), (10, "HIGH"), (3, "ATTENTION"), (1, "NORMAL")]   # attempts in the window
LOGIN_ALERT = 3              # below this, attempts are shown only as information
LOGIN_ATTEMPTS = 10          # from here on, the address becomes a suspect
SPRAY_WINDOW = 300           # seconds
SPRAY_ATTENTION = 10         # addresses that only came to try the same login page, inside the window
SPRAY_HIGH = 20
LOGIN_SIZE_CHANGE = 10       # bytes of difference that make a login response "different"
MAX_LINE = 200_000           # characters; servers cut far below this, so a longer line is not a real one
PROBE_MEDIUM = 2             # different well-known paths that returned an error
PROBE_HIGH = 5
ENUM_WINDOW = 300            # seconds
ENUM_COUNT = 30              # different numbers on the same path inside the window
VOLUME_WINDOW = 10           # seconds
VOLUME_COUNT = 300           # requests inside the window
AGENT_ROTATION = 15          # different User-Agents from the same IP
SIZE_JUMP = 1.5              # response 50% larger than the largest normal one
SIZE_JUMP_MIN = 500          # and at least this many extra bytes
HANDOVER_MIN = 10            # tool requests needed before looking for a person taking over
MAX_SUSPECTS = 50            # addresses shown in full; --all shows every one
LIST_LIMIT = 200             # items in one list; --all shows every one
COLLAPSE = 5                 # hide runs of at least this many plain errors in request lists

# ---------------------------------------------------------------- patterns
# The log holds text written by the attacker. No pattern here may need time that grows with the square of
# the line size: avoid two open repetitions (such as \s* or .*) that can match the same characters.
LINE = re.compile(
    r'^(?:[^\s:]+:\d+ |'                    # site:port (vhost_combined format), or only the site before an address
    r'(?=[\w.-]*[A-Za-z])[\w.-]+ (?=\d{1,3}(?:\.\d{1,3}){3} |[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:.]+ ))?'
    r'(?P<ip>[^\s,]+)(?:, ?[^\s,]+){0,20} '  # some servers write "visitor, proxy, proxy"
    r'\S+ (?P<user>.*?) '
    r'\[(?P<date>[^\]\[]{1,40})\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<agent>(?:[^"\\]|\\.)*)")?'
)
DATE = re.compile(r'(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})')
MONTH_NAMES = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
MONTHS = {name: i for i, name in enumerate(MONTH_NAMES, 1)}

TOOLS = re.compile(
    r'\b(sqlmap|nikto|nmap|dirbuster|gobuster|wfuzz|ffuf|fuzz faster|feroxbuster|dirsearch|dirb|'
    r'hydra|nuclei|wpscan|joomscan|masscan|zgrab|acunetix|netsparker|invicti|nessus|openvas|qualys|burp\w*|zaproxy|'
    r'owasp zap|whatweb|metasploit|arachni|w3af|havij|commix|httrack|xsstrike|dalfox|wapiti|skipfish|sqlninja|'
    r'nosqlmap|jsql|absinthe|bsqlbf|fimap|uniscan|webshag|grabber|dotdotpwn|padbuster|droopescan|cmsmap|patator|'
    r'medusa|zmeu|jorgee|morfeus|libredtail\S*|l9scan|l9explore|leakix|jaeles|testssl|sslscan|whatwaf|wafw00f|'
    r'vega(?=/)|appscan|webinspect|paros|core-project|rustbuster|gospider|hakrawler|kiterunner|xray|detectify)\b', re.I)
SCRIPTS = re.compile(
    r'^(curl|wget|python-requests|python-urllib|go-http-client|libwww-perl|java|httpie)\b', re.I)
DIRB_AGENT = "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"

# (type, name, pattern). The type is what goes in the QA mode test list.
_URL_PARAM = (r"[?&](?:url|uri|link|src|dest|file|page|path|target|proxy|fetch|img|include|inc|template|name|doc|"
              r"document|folder|root|dir|view|content|lang|module|conf|load|read|download)=")
# English words such as "echo" and "sleep" only count when what follows looks like an argument.
_SHELL = (r"(?:(?:id|ls|cat|whoami|uname|wget|curl|nc|ncat|bash|sh|ping|env|printenv|ifconfig|ipconfig|netstat|"
          r"nslookup|pwd|hostname|systeminfo|tasklist|certutil|powershell|busybox|chmod|telnet|tftp|ps)(?:\.exe)?"
          r"(?=\s|$|\)|`|;|\||&|\$|<)|echo\s{1,9}\w{1,40}(?=\s*(?:$|&|;|\|))|(?:echo|sleep|type|dir|find|net|touch|rm|head|tail|more|less|dig|set|"
          r"awk|sed|grep|exec|cmd(?:\.exe)?)\s{1,9}(?:[-/\\.$\d'\"%*]|\w{1,20}[.:\\/]|"
          r"(?:user|localgroup)\b)|(?:php|perl|python[\d.]{0,5}|ruby|node|lua)\s{1,9}-[cer]\b)")
_LOCAL = (r"(?:127\.|localhost|0\.0\.0\.0|\[::|169\.254\.|10\.\d|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|metadata\.|"
          r"0x7f|0177\.|2130706433|\d{8,10}(?=[/:]|$)|[\w.-]{0,60}(?:localtest\.me|nip\.io))")
ATTACKS = [
    ("sqli", "SQL injection", re.compile(
        r"union\s+(all\s+|distinct\s+)?\(?select\b|information_schema|"
        r"['\"][)\s]{0,9}(or|and|\|\||&&)\s+(not\s+)?\(?['\"]?\w+['\"]?\s*(=|<|>|like\b)|"
        r"\b(or|and)\s+(not\s+)?\(?\d+\)?\s*(=|<>|like\b|between\b)\s*['\"(\w]|"
        r"\b(or|and)\s+(not\s+)?\(?(ascii|substr(ing)?|length|exists|ord|mid|char|if|cast|exp|elt|make_set|sleep|"
        r"error|json|updatexml|\(?select)\s*\(?[^&]{0,80}[(=>]|"
        r"\bcase\s+when\b[^&]{1,300}\bthen\b|\b(iif|elt|if)\s*\(\s*\(?[\d(][^&]{0,200},|"
        r"\b((?:pg_)?sleep|benchmark)\s*\(\s*(\d|\()(?![^)]{0,20}[a-z]{4})|"
        r"\b(extractvalue|updatexml|load_file|gtid_subset|json_keys|randomblob|generate_series|"
        r"crypt_key|raise_?error|xmltype|regexp_substring)\s*\(|\bexp\s*\(\s*~|procedure\s+analyse\s*\(|"
        r"[(,;'\"|]\s{0,9}select\s[^&]{0,300}(\bfrom\b|\(|@@|\d)|\(\s*select\s+(\w+\s*\)|')|"
        r"\b(dbms_\w{1,30}|utl_(http|inaddr|smtp|file)|ctxsys)\.\w|\bxp_(cmdshell|dirtree|fileexist|regread)|"
        r"sp_executesql|\b(sysibm\.|sysmaster:|sqlite_master|pg_catalog|sysobjects|sys\.(objects|databases|tables)|"
        r"mysql\.user|rdb\$)|@@(version|datadir|hostname)|\binto\s+(out|dump)file\b|"
        r"waitfor\s+(delay|time)|\bhaving\s+\d+\s*[=<>]|\brlike\s*\(|"
        r";\s{0,9}(insert\s+into|update\s+\w+\s+set|delete\s+from|drop\s+(table|database)|declare\s+@|exec(ute)?\s+\w+\W|"
        r"call\s+\w+\s*\(|create\s+(table|user|function|alias)|alter\s+(table|user)|select\s+\w+\s*\(|iif\s*\(|shutdown\b)|"
        r"[\w)]['\"]\)?;?(--|#(?=$|&))|=['\"][)\s;]{0,9}--[\s-]{0,9}(?=$|&)|[\w]['\"][)\s;]{1,9}(--[\s-]{0,9}|#)(?=$|&)|"
        r"\d\)?;?\s?--[\s-]{0,9}(?=$|[&?])|"
        r"[=\d)'\"]\s{1,9}(order|group)\s+by\s+\d+\s*(--|#|&|$)|[?&]\w{0,40}id=\d+'(?=$|&)", re.I)),
    ("nosqli", "NoSQL injection", re.compile(
        r"\[\$(ne|gt|lt|gte|lte|regex|where|n?in|exists|or|and)\]|"
        r"\{\s*['\"]?\$(ne|gt|gte|lt|lte|regex|where|nin|exists|or)['\"]?\s*:|\|\|\s*['\"]?1['\"]?\s*==\s*['\"]?1", re.I)),
    ("ldap", "LDAP injection", re.compile(
        r"\*\s{0,5}\)\s{0,5}\(|\)\s{0,5}\(\s{0,5}[|&!]\s{0,5}[()]|\)\s{0,5}\(\s{0,5}[|&!]?\s{0,5}\(?\w{1,30}=[^()]{0,60}\*|"
        r"\)\(\w{1,30}=\w{0,40}\)\)?\(", re.I)),
    ("xss", "XSS", re.compile(
        r"<\s*(?:/\s*)?(script|svg|iframe|object|embed|base|math|style|marquee|applet|frameset)\b|<\s*meta\s[^<>]{0,60}http-equiv|"
        r"\b(java|vb)script:\s{0,5}[\w%(\\]{1,40}[(=.`:]|data:text/html|"
        r"<[^<>]+[\s/\"']on[a-z]{3,25}\s{0,9}=|\bsrcdoc\s*=|"
        r"['\"][^<>&]{0,200}\bon[a-z]{3,25}\s{0,9}=\s{0,9}['\"]?[\w.]{1,60}[(`]|"
        r"['\"`;)}>]\s{0,9}(alert|prompt|confirm)\s{0,3}[(`]|\b(alert|prompt|confirm)\s{0,3}[(`]\s{0,3}(\d|['\"/`]|document)|"
        r"document\.(cookie|domain|write|location)\b|string\.fromcharcode|<[^<>]{1,40}\bstyle\s*=[^<>]{0,100}"
        r"(expression|url)\s*\(", re.I)),
    ("phpcgi", "PHP code execution through CGI arguments (CVE-2012-1823, CVE-2024-4577)", re.compile(
        r"\?\s*-(s\s*$|d\s*\w+)|\b(allow_url_include|auto_prepend_file|auto_append_file)\s*=", re.I)),
    ("code", "Code injection (PHP, Java, Node.js or Python)", re.compile(
        r"\b(phpinfo|shell_exec|passthru|base64_decode|call_user_func(_array)?|file_get_contents|file_put_contents|"
        r"proc_open|popen|create_function|gzinflate|str_rot13|move_uploaded_file)\s{0,3}\(|"
        r"\b(eval|assert|system|exec)\s{0,3}\(\s{0,3}['\"$\\(]|=call_user_func|think\\\w{1,40}/|invokefunction\b|"
        r"config-create|pearcmd|\$_(get|post|server|request|cookie|files|session|env)\b|\$globals\b|"
        r"\b(phar|expect|zip|data|glob|ogg|zlib)://|=data:[^,&]{0,60}(;base64|,<)|"
        r"\b[oc]:\d{1,9}:\"[\w\\]{1,100}\":\d|class\.module\.classloader|"
        r"\bjava\.lang\.(runtime|processbuilder|system|class|thread)|java\.(util\.scanner|net\.url)|processbuilder\b|"
        r"getruntime\b|_memberaccess|@ognl|opensymphony\.xwork2|\bro0ab[\w+/]{4}|aced0005|"
        r"%\{\s{0,5}[(#\d]|\$\{\s{0,5}[(#]|__proto__|constructor\s?[\].\[]{1,2}\s?(prototype|constructor)|"
        r"\bchild_process\b|_\$\$nd_func|process\.(mainmodule|binding|env)\b|\brequire\s{0,3}\(\s{0,3}['\"]|"
        r"__import__|\bos\.(system|popen)\b|subprocess\.|__(class|globals|subclasses|builtins|mro)__", re.I)),
    ("traversal", "Path traversal / file read", re.compile(
        r"(\.{2,6}[/\\]{1,4}){2}|=\.\.[/\\][^&\s]{0,200}\.(php\d?|conf|config|ini|log|env|ya?ml|sql)\b|"
        r"=/(etc|var|proc|root)/|=/(opt|usr)/[\w.-]{1,60}/|/etc/(passwd|shadow|group|hosts|services|issue|crontab|"
        r"fstab|sudoers|ssh/|apache2/|nginx/|httpd/|mysql/|php)|\bphp://(filter|input)|(win|boot|system|php)\.ini\b(?=\W|$)|"
        r"/proc/(self|version|\d{1,7}|cmdline|mounts|net)\b|file:/{1,3}(etc|proc|var|[a-z]:|windows|home|root)|"
        r"[a-z]:[/\\]{1,4}(windows|winnt|boot|inetpub|users|xampp|autoexec)|/(web|meta)-inf/\w|/\.\.;/|;/\.\./|"
        r"/@fs/|\.\w{1,5}\x00|\x00\.\w|=[^&\s]{0,200}/\.(bash_history|ssh/|aws/)", re.I)),
    ("command", "Command injection", re.compile(
        r"(;|\||\$\(|(?<!`)`(?!`)|\n|&&)\s{0,9}(/(usr/)?(local/)?s?bin/)?" + _SHELL + r"|"
        r"&\s{0,5}(whoami|ipconfig|ifconfig|uname|systeminfo|tasklist|nslookup|powershell)\b(?!\s*=)|"
        r"&\s{1,5}(dir|id|ls|cat|type|ping|net|echo|sleep|curl|wget)(\s|$|&)|"
        r"\$\{?IFS\b|/bin/(ba|da|z|k|c|a)?sh\b|/dev/(tcp|udp)/|\bcmd(\.exe)?\s{0,5}/[ck]\b|"
        r"\bpowershell(\.exe)?\s{1,5}-|\bcat\s{1,5}/etc/|\b(wget|curl)\s[^&]{1,200}(\||;|&&)\s{0,5}(ba|da)?sh\b|"
        r"\bbusybox\s|\brm\s+-rf?\b|\bchmod\s+(\+x|[0-7]{3,4})\b|/cgi-bin/[^?]{0,300}/sh$", re.I)),
    ("ssti", "Template injection (SSTI)", re.compile(
        r"\{\{(?=[^{}]*(\d\s*[*+]\s*['\"\d]|[(\[|]|__|config\b|self\b|request\b|settings\b))(?:[^{}]|\{(?!\{)|\}(?!\}))*\}\}|"
        r"[$#@*]\{\s*\d+\s*[*+]\s*\d+\s*\}|<%=[^%]*%>|\{%[^%]{0,200}\([^%]{0,200}%\}|\$\{\s?T\(|#set\s?\(\s?\$|\{(php|system)\}", re.I)),
    ("ssi", "Server-side include injection (SSI)", re.compile(r"<!--\s{0,5}#\s{0,5}(exec|include|echo|printenv|config)\b", re.I)),
    ("ssrf", "SSRF (server reaching an internal address)", re.compile(
        r"=\s?(?:https?:)?//(?:[^/@&\s]{1,60}@)?" + _LOCAL + r"|=\s?(?:gopher|dict|ldap|tftp|sftp|netdoc|jar)://", re.I)),
    ("rfi", "Remote file inclusion (RFI)", re.compile(
        _URL_PARAM + r"(?:(?:https?|ftp)://[^&\s]{1,500}(?:\.(?:txt|php\d?|phtml|inc)(?=$|[?&\s\x00])|\?+$)|"
        r"(?:ftp|smb)://[^&\s]{1,300}|\\\\[\w.-]{1,100}\\)|[?&][\w\[\].-]{1,60}=(?:https?|ftp)://[^&\s?]{1,300}(?:\.(?:txt|inc)\??|\?+)$", re.I)),
    ("redirect", "Open redirect", re.compile(
        r"[?&](?:next|url|redirect\w*|return\w*|goto|dest|continue|destination|rurl|target|redir)="
        r"(?:/{2,9}|/\\|\\\\|https?:/{0,1}(?=[\w])|https?:/{3,9})[\w.-]+\.[a-z]{2,}", re.I)),
    ("crlf", "Header injection (CRLF)", re.compile(
        r"[\r\n]\s{0,20}(set-cookie|location|content-\w{1,40}|x-[\w-]{1,40}|host|refresh|link|remote-addr)\s{0,20}:|"
        r"[\r\n]\s{0,20}(get|post|head|put)\s{1,9}\S{1,200}\s{1,9}http/\d|[\r\n]\s{0,20}http/\d\.\d\s\d", re.I)),
    ("xxe", "XXE", re.compile(r"<!(doctype\s{1,9}[^<>]{1,200}(\[|system|public)|entity\b)|<xi:include|xmlns:xi=", re.I)),
    ("webshell", "Webshell use", re.compile(
        r"/(c99|r57|b374k|wso\d*|webshell|shell|cmd|backdoor|alfa\w{0,20}|indoxploit|phpspy|gel4y|priv8|mini)"
        r"\.(php\d?|phtml|aspx?|jsp)\b|"
        r"\.(php\d?|phtml|aspx?|jspx?)\?([^?]*&)?(cmd|exec|command|execute|shell|0)=\s{0,5}([/.]|\S{1,60}\s|"
        r"(id|whoami|ls|dir|pwd|uname|cat|ps|ipconfig|ifconfig|env|hostname|netstat|phpinfo\W{0,9})(\W|$))|"
        # Sites have their own programs in /images or /files (captcha.php, thumb.php), so only folders of uploads count.
        r"/(wp-content/uploads|uploads?)/(?:[^?\s]{0,200}/)?(?!(index|\w{0,20}(captcha|thumb|image|download|upload|view)"
        r"\w{0,20})\.)[^?/\s]{1,100}\.(php\d?|phtml|aspx?|jspx?)(\?|$)", re.I)),
]
# These are also searched in the Referer and the User-Agent.
HEADER_ATTACKS = [
    ("logpoisoning", "Log poisoning (PHP code written to the log)", re.compile(r"<\?(php\b|=|\s{0,5}(echo|system|eval|exec))", re.I)),
    ("log4shell", "Log4Shell (CVE-2021-44228)", re.compile(
        r"\$\{\s*(jndi|\$\{|lower:|upper:|env:[^}]{0,60}:-|sys:|::-|date:')", re.I)),
    ("shellshock", "Shellshock (CVE-2014-6271)", re.compile(r"\(\)\s*\{\s*(:|_|\w{1,20})?[^{}]{0,60}\}\s*(;|>)", re.I)),
]
# Encodings that only exist to get around a filter. They are gone after decoding, so the original text is used.
ODD_ENCODING = re.compile(r"%(25)?(c0%(25)?(ae|af)|c1%(25)?9c|e0%(25)?80%(25)?a[ef]|uff0e|u002e|u2215|u2216)", re.I)

# Browsers describe themselves as "(X11; Linux; id)", where "id" is the language and not a command.
AGENT_FIELDS = re.compile(r"(?<![$\w])\([^()$`|&]*(\)|$)|;\s{0,5}\w{1,20}\s{0,5}(?=[;)]|$)")

ATTACK_PATTERNS = {kind: pattern for kind, _, pattern in ATTACKS + HEADER_ATTACKS}
ATTACK_NAMES = {kind: name for kind, name, _ in ATTACKS + HEADER_ATTACKS}
TYPES = dict(ATTACK_NAMES, scan="Directory scan", bruteforce="Login brute force",
             probe="Probing of well-known paths", tool="Attack tool",
             secret="Password, token or personal data in the URL", exposed="Sensitive file served",
             openfolder="Folder with a sensitive name answered 200",
             enumeration="Number enumeration (possible IDOR)", method="Unusual HTTP method")

# Portuguese words are here on purpose: many target sites use them.
SECRET_NAMES = re.compile(
    r"senha|passw(or)?d|passwort|passphrase|passcode|pwd|(?<!com)pass\d?$|^pw$|^otp$|secret(?!ar)|segredo|"
    r"(?<!csrf)(?<!xsrf)(?<!csrf[_-])(?<!xsrf[_-])token(id)?\d?$|bearer|(api|private|access|encryption|auth)[_-]?key|"
    r"session_?id|sess(ao|ion)$|phpsessid|jsessionid|jwt|^cv[vc]2?$|^saml(response|request)$", re.I)
# These may be a secret or an ordinary value (code=BR). They are hidden, but do not count as a finding.
MAYBE_SECRET_NAMES = re.compile(
    r"^(key|chave|code|sid|pin|sig|state|nonce|auth|authorization|credentials?|credencia(l|is)|hash|ticket|assertion)$|"
    r"token|signature|assinatura|[_-](key|sig|ticket)$|[a-z]Key$|authenticity", re.I)
# Answers such as ?reset_password=success are not the password.
PLAIN_VALUE = re.compile(r"(true|false|yes|no|on|off|sim|n[aã]o|ok|[01]|null|none|undefined|success|sucesso|sent|done|"
                         r"expired|invalid|required|errors?|failed|changed|updated|reset|forgot|missing)?$", re.I)
# "password":"x" in JSON, password: x and password%3Dx inside another text.
_QUOTE = r"(?:%(?:25){0,3}2[27]|\\?[\"'])"
_SPACE = r"(?:\s|\+|%(?:25){0,3}20){0,3}"
LOOSE_SECRET = re.compile(
    r"(?:senha|segredo|passw(?:or)?d|passcode|passphrase|secret(?!ar)|(?<!csrf)(?<!csrf[_-])(?<!xsrf)(?<!xsrf[_-])token(?!s)|api[_-]?key|private[_-]?key|access[_-]?key|"
    r"pwd|bearer|cvv)(?:[\w-]{0,20}?)" + _QUOTE + "?" + _SPACE + r"(?::|=|%(?:25){0,3}3[AD])" + _SPACE
    + r"(?:" + _QUOTE + r"((?:(?!" + _QUOTE + r")[^&\s])+)|((?:(?!%(?:25){0,3}(?:26|2C|7D))[^&#\s\"',}])+))", re.I)
# /reset/TOKEN: the secret is part of the path.
PATH_SECRET = re.compile(
    r"/(?:[\w-]{0,30}(?:reset|recover|recuperar|redefinir|password|senha|token|magic|activat|ativar|confirm|verify|"
    r"invit|convite|unsubscribe)[\w-]{0,30})/((?:[\w-]{1,30}/){0,2})([\w.~=%-]{8,600})(?=[/?&#\s\"]|$)", re.I)
CARD = re.compile(r"(?<![\d.])[2-6](?:[ +-]?\d){12,18}(?![\d.])")
CARD_NAME = re.compile(r"card|cartao|(^|[_-])(cc|pan)([_-]|$)", re.I)
# The start of a parameter, even when it is encoded inside another one: ?a=, &a=, %3Fa%3D, %2526a%253D
PARAMETER = re.compile(
    r"(?:[?&;#]|%(?:25){0,3}(?:3F|26|3B))((?:(?!%(?:25){0,3}(?:3D|3F|26|3B))[^=&;?#\s\"]){1,64})(?:=|%(?:25){0,3}3D)", re.I)
VALUE = re.compile(r"(?:(?!%(?:25){0,3}26|;[\w.\[\]-]{1,40}=)[^&#\s\"])+", re.I)
URL_LOGIN = re.compile(r"((?:://|%3A%2F%2F)[^\s/:@?&#]{1,64}(?::|%3A))([^\s/@?&#]{1,128})(?=@|%40)", re.I)
JWT = re.compile(r'(?<![\w-])(eyJ)([\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*)?)')
EMAIL = re.compile(r'([\w.+-]{1,3})([\w.+-]{0,64}(?:@|%40)(?:[\w-]{1,63}\.){1,8}'
                   # The last part is letters and not a file type: logo@2x.png and vue@3.4 are not emails.
                   r'(?!(?:png|jpe?g|gif|svg|webp|avif|ico|css|m?js|jsx|tsx?|map|json|html?|php|aspx?|jsp|woff2?|ttf|'
                   r'eot|pdf|zip|gz|tgz|mp[34]|webm|xml|txt|vue)(?![\w-]))[a-z]{2,24}(?![\w-]|\.\w))', re.I)
# CPF is the Brazilian personal tax number.
CPF = re.compile(r'(?<![\d.])(\d{3})(\.\d{3}\.\d{3}-\d{2})(?!\d)|([?&]cpf=)(\d{11})(?!\d)', re.I)

# Files that are not meant for visitors. These patterns get the decoded path: see exposed() and sensitive().
EXPOSED = re.compile(
    r'(\.(sql|sqlite3?|mdb|dump|rdb|bak|old|orig|save|sw[op]|pem|ppk|p12|pfx|jks|kdbx?|ovpn|tfstate(\.backup)?)|\w~|'
    r'(?<!/changelog)\.log|(server|ssl|tls|priv|private|cert|rsa|host|www|\w\.[a-z]{2,6})\.key|'
    r'\.(sql|sqlite3?|db|bak|log|env)\.(gz|zip|bz2|xz|7z|rar|zst)|\.(php\d?|aspx?|jsp|ini|conf|config|ya?ml)\.(txt|inc|\d)|'
    r'(?<!/thumbs)\.db|/(config|settings|database|db|app|application|parameters|php|\.user|my|odbc)\.ini|\.conf|/(web|app)\.config|/appsettings[\w.-]{0,40}\.json|/\.terraform/.+|/\.kube/config|'
    r'/docker-compose[\w.-]{0,30}\.ya?ml|/[\w.-]{0,40}service[_-]?account[\w.-]{0,40}\.json|/\.vscode/sftp\.json|'
    r'/sftp-config\.json|/debug/pprof/\w{1,30}|'
    r'/(secrets?|credentials?|passwords?|senhas?|database)(\.(json|ya?ml|txt|csv|xlsx?|docx?))|'
    r'/(users?|usuarios?|clientes?|customers?|accounts?|contas?|emails?)\.(csv|xlsx?)|'
    r'/\.env(\.(?!example|sample|dist|template)[\w-]{1,40})?|/\.(git|svn|hg)/.+|/\.ds_store|/\.htpasswd|'
    r'/\.aws/(credentials|config)|/\.ssh/.+|/id_(rsa|dsa|ecdsa|ed25519)|/\.docker/config\.json|'
    r'/\.(npmrc|netrc|pgpass|bash_history|mysql_history)|/server-status|/(php)?info\.php|'
    r'/actuator/(env|heapdump|threaddump|configprops|httptrace))$', re.I)
# A compressed file is often a normal download. It only counts when the name says that it is a copy of the site.
ARCHIVE = re.compile(r'\.(zip|rar|7z|tgz|tbz2?|tar|(tar\.)?(gz|bz2|xz|zst))$', re.I)
COPY_WORD = re.compile(r'^[a-z]*(backup|bkp|bckp)s?$|^(bak|dump)s?$', re.I)
# These words only count when the whole name is made of them: db.zip and old_site.zip, but not db-browser.zip.
SITE_WORDS = set("db database banco dados site sites www wwwroot public html htdocs webroot old config conf configs prod "
                 "producao production staging homolog wordpress wp web full latest final copia copy sql mysql senhas "
                 "passwords".split())
SENSITIVE = re.compile(r'(\.(backup|config|ini|key|zip|rar|7z|tgz|tar)|\.tar\.(gz|bz2|xz)|/\.htaccess)$', re.I)
PROBE = re.compile(
    r'(/\.env|/\.git/|/\.aws/|/\.ssh/|/\.vscode/|/wp-login\.php|/wp-admin|/xmlrpc\.php|/wp-content/plugins/|'
    r'/phpmyadmin|/pma/|/adminer|/manager/html|/actuator|/solr/|/jenkins|/cgi-bin/|/phpunit/|/HNAP1|'
    r'/\.(bash|mysql)_history|/containers/json|/sdk/weblanguage|/\+cscoe\+|/wls-wsat|/_async/|/bea_wls_internal|/geoserver|/remote/login|'
    r'/dana-na/|/dana-ws/|/vpn/|/ecp/|/druid/|/nacos|/jmx-console|/invoker/|/hudson|/_profiler|/sftp-config|'
    r'/wp-json/wp/v2/users|/wp-config|/eval-stdin|/\.svn/|/\.ds_store|/\.htpasswd|/struts|/login\.action|/shell\b|'
    r'/web\.config|/api/jsonws|/ws_utc|/clusterdaemon|/druid|/web-console|/cgi-bin/luci|/boaform|/setup\.cgi|/config\.(php|json|yml)|/server-status|/phpinfo\.php|/telescope|/_ignition|'
    r'/owa/|/autodiscover|/console\b|/swagger|/v2/_catalog)', re.I)
# Folder names that usually hold something private. English and Portuguese.
PRIVATE_NAME = re.compile(
    r"^[._]?(restrit[oa]s?|restricted|admin|administrator|administracao|administrativo|painel|intranet|"
    r"configuracao|configuracoes|config|configs|conf|settings|backups?|bkp|dump|private|privad[oa]s?|"
    r"intern[oa]s?|internal|secret|secrets|secreto|confidencial|confidential|senhas|passwords|"
    r"database|banco|phpmyadmin|adminer|logs?)$|^_(docs?|old|src|tmp|temp|dev|test|teste|private)$", re.I)
RARE_METHODS = {"TRACE", "TRACK", "CONNECT", "PROPFIND", "MOVE", "COPY", "MKCOL", "DEBUG"}
LOGIN = re.compile(
    r'login|logon|\blog[_-][io]n\b|(?<!de)(?<!as)sign[_-]?in(?!g|fo)|j_security_check|entrar|logar|autentic|xmlrpc|/auth(enticat\w{1,5})?(/(local|basic|password|token))?/?$|'
    r'/(valida|verifica|acessa)r?([_-]?(login|senha|usuario|acesso)[^/]*|\.\w{2,4})$', re.I)
# Not a password: leaving the site, or a program renewing its own access.
NOT_LOGIN = re.compile(r'log[_-]?(out|off)|sign[_-]?out|/sair\b', re.I)
SESSION = re.compile(r'/sessions?/?$', re.I)       # login of many APIs, but it only counts when it was refused
RENEWAL = re.compile(r'/tokens?/?$|refresh|renew|/oauth2?/', re.I)
# Pages that are clearly the door of a login. Few attempts only count here, because POST is also normal use.
LOGIN_DOOR = re.compile(
    r'(login|logon|\blog[_-][io]n|(?<!de)(?<!as)sign[_-]?in(?!g|fo)|j_security_check|entrar|autenticar|authenticate)[^/]*/?$|'
    r'/(admin|administrator|intranet|portal|painel|auth|restrito|acesso)(\.\w+|/|/index\.\w+)?$', re.I)
PAGING = re.compile(r'([?&](page|pag|pagina|paged|pg|offset|start|limit)=|/(page|pagina)/)$', re.I)
STATIC = re.compile(r'\.(css|js|png|jpe?g|gif|svg|ico|woff2?|ttf|webp|map)$', re.I)
SYSTEMS = [("Windows NT 10.0", "Windows 10/11"), ("Windows NT 6.1", "Windows 7"),
           ("Windows NT 5.1", "Windows XP"), ("Windows", "Windows"), ("Android", "Android"),
           ("iPhone", "iPhone"), ("Mac OS X", "macOS"), ("Linux", "Linux")]

Request = namedtuple("Request", "n ip when method url path status size referer agent user attacks")
# lines: number of every log line that belongs to the finding
# signs: list of (request, text) with signs that the attack may have worked
Finding = namedtuple("Finding", "kind title confidence reason evidence lines signs", defaults=[()])


# ---------------------------------------------------------------- reading
@lru_cache(maxsize=50000)
def parse_date(text):
    m = DATE.match(text)
    if not m or m[2] not in MONTHS:
        return None
    offset = timedelta(hours=int(m[8]), minutes=int(m[9])) * (-1 if m[7] == "-" else 1)
    try:
        return datetime(int(m[3]), MONTHS[m[2]], int(m[1]), int(m[4]), int(m[5]), int(m[6]),
                        tzinfo=timezone(offset))
    except ValueError:
        return None


@lru_cache(maxsize=50000)
def find_attacks(url, referer, agent):
    """Returns the attack types found, decoding %27, %2e and so on up to three times."""
    path, _, query = url.partition("?")
    text = unquote(unquote(unquote(path))) + "?" + unquote_plus(unquote(unquote_plus(query)))
    # %uff1c is an old way to write "<". Wide letters become the common ones.
    text = re.sub(r"%u([0-9a-f]{4})", lambda m: chr(int(m[1], 16)), text, flags=re.I)
    if not text.isascii():
        text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"/\*!\d{0,6}|\*/", " ", re.sub(r"/\*[^*!][^*]{0,100}\*/|/\*\*/", " ", text))    # UNION/**/SELECT
    if ATTACK_PATTERNS["phpcgi"].search(text):
        # There, php://input carries the code to run. It is not an attempt to read a file.
        text = re.sub(r"php://(input|filter)", "", text, flags=re.I)
    found = [kind for kind, _, pattern in ATTACKS if pattern.search(text)]
    if "/oembed" in path and "rfi" in found:           # its whole job is to receive the address of a page
        found.remove("rfi")
    if ODD_ENCODING.search(url) and "traversal" not in found:
        found.append("traversal")
    # Some attacks go in the program name, for a panel or a database that stores it.
    found += [kind for kind in ("sqli", "xss") if kind not in found and ATTACK_PATTERNS[kind].search("=" + agent)]
    if "command" not in found and ATTACK_PATTERNS["command"].search(AGENT_FIELDS.sub(" ", agent)):
        found.append("command")
    everything = " ".join((text, referer, agent))
    found += [kind for kind, _, pattern in HEADER_ATTACKS if pattern.search(everything)]
    return tuple(found)


def short_lines(file):
    """The lines of the file. A line without end is cut, so a file made to fill the memory does not."""
    while True:
        line = file.readline(MAX_LINE + 1)
        if not line:
            return
        yield line
        while len(line) > MAX_LINE and not line.endswith("\n"):
            line = file.readline(MAX_LINE + 1)


def read_log(filename):
    requests, bad_lines, total = [], [], 0
    opener = gzip.open if filename.endswith(".gz") else open
    with opener(filename, "rt", encoding="utf-8-sig", errors="replace", newline="\n") as file:
        for n, line in enumerate(short_lines(file), 1):
            if not line.strip():
                continue
            total += 1
            m = LINE.match(line) if len(line) <= MAX_LINE else None
            when = parse_date(m["date"]) if m else None
            if not when:
                bad_lines.append(n)
                continue
            parts = m["request"].split(" ")
            if len(parts) > 2:
                method, url = parts[0], " ".join(parts[1:-1])
            elif len(parts) == 2:
                method, url = parts
            else:
                method, url = "?", m["request"]
            referer, agent = m["referer"] or "-", m["agent"] or "-"
            requests.append(Request(
                n, m["ip"], when, method, url, url.partition("?")[0], int(m["status"]),
                0 if m["size"] == "-" else int(m["size"]), referer, agent,
                m["user"], find_attacks(url, referer, agent)))
    return requests, bad_lines, total


# ---------------------------------------------------------------- safe text
def random_looking(value):
    """abc123def456 is a token; order-status and 2026 are not."""
    if re.search(r"\.(html?|php|aspx?|jsp|js|css|png|jpe?g|pdf)$", value, re.I):
        return False
    letters, digits = re.search(r"[A-Za-z]", value), re.search(r"\d", value)
    return bool(letters and digits or len(value) >= 24 and "-" not in value)


def is_card(text):
    """The check digit that every payment card has (Luhn)."""
    digits = [int(c) for c in text if c.isdigit()]
    return sum(sum(divmod(d * 2, 10)) if i % 2 else d for i, d in enumerate(reversed(digits))) % 10 == 0


def find_secrets(text):
    """Values that hold a secret: [(start, end, certain)], in order. Finds encoded names, JSON and /reset/TOKEN too."""
    found, position = [], 0
    while True:
        m = PARAMETER.search(text, position)
        if not m:
            break
        position = m.end()
        name = m[1]
        for _ in range(3):
            name = unquote(name)
        # user[password] and login.password: only the last part is the name.
        name = re.split(r"[\[.]", name.rstrip("] "))[-1] or name
        certain = bool(SECRET_NAMES.search(name))
        value = VALUE.match(text, position) if certain or MAYBE_SECRET_NAMES.search(name) else None
        if value:
            found.append((*value.span(), certain and not PLAIN_VALUE.match(unquote_plus(value[0]))))
            position = value.end()
    for m in LOOSE_SECRET.finditer(text):
        start, end = m.span(1) if m[1] else m.span(2)
        found.append((start, end, not PLAIN_VALUE.match(unquote_plus(text[start:end]))))
    for m in PATH_SECRET.finditer(text.partition("?")[0]):
        if random_looking(m[2]):
            found.append((*m.span(2), True))
    for m in CARD.finditer(text):
        if is_card(m[0]):
            name = re.search(r"([\w-]{1,40})=$", text[max(0, m.start() - 42):m.start()])
            found.append((*m.span(), bool(name and CARD_NAME.search(name[1]))))
    joined = []
    for start, end, certain in sorted(found):
        if joined and start < joined[-1][1]:
            joined[-1] = (joined[-1][0], max(end, joined[-1][1]), certain or joined[-1][2])
        else:
            joined.append((start, end, certain))
    return joined


@lru_cache(maxsize=50000)
def mask(text):
    def hide(value):
        return (value[:2] if len(value) >= 8 else "") + "*****"
    out, position = [], 0
    for start, end, _ in find_secrets(text):
        out += [text[position:start], hide(text[start:end])]
        position = end
    text = "".join(out) + text[position:]
    text = JWT.sub(r"\1*****", URL_LOGIN.sub(r"\1*****", text))
    text = CPF.sub(lambda m: (m[1] or m[3]) + "*****", text)
    return EMAIL.sub(r"\1*****", text)


def clean(text, limit=160):
    """Masks secrets and drops control characters: the log holds text written by the attacker."""
    text = "".join(c if c.isprintable() else "?" for c in mask(text))
    return text if len(text) <= limit else text[:limit] + "..."


def secret_kinds(r):
    """What is sensitive in the URL or the Referer of this request."""
    return kinds_in(r.url) + [kind for kind in kinds_in(r.referer) if kind not in kinds_in(r.url)]


@lru_cache(maxsize=50000)
def kinds_in(text):
    kinds = ["password or token"] if URL_LOGIN.search(text) or any(sure for *_, sure in find_secrets(text)) else []
    return kinds + [name for name, pattern in (("JWT token", JWT), ("CPF", CPF), ("email", EMAIL))
                    if pattern.search(text)]


def copy_of_the_site(path):
    """True for a compressed file whose name, or folder, says that it is a copy of the site or of its data."""
    folder, _, name = ARCHIVE.sub("", path).rpartition("/")
    words = [word for word in re.split(r"[^a-z]+", name.lower()) if word]
    return (any(COPY_WORD.match(word) for word in words) or bool(words) and set(words) <= SITE_WORDS
            or bool(re.search(r"\.(com|net|org|gov|edu|io)(\.[a-z]{2})?$", name, re.I))
            or any(COPY_WORD.match(part) for part in folder.split("/")))


@lru_cache(maxsize=50000)
def exposed(path):
    """True when the path is a backup, a key, a database, a settings file or something else that should be private."""
    path = "/" + unquote(path).lstrip("/")
    return bool(EXPOSED.search(path) or ARCHIVE.search(path) and copy_of_the_site(path))


def sensitive(path):
    """Like exposed(), plus files that may be a normal download, such as any .zip. These are only marked."""
    return exposed(path) or bool(SENSITIVE.search(unquote(path)))


@lru_cache(maxsize=50000)
def private_folder(path):
    """/_restrito/a/b.txt -> /_restrito/ when a folder in the path has a sensitive name, else None."""
    parts = unquote(path).split("/")
    folders = parts[1:] if path.endswith("/") or "." not in parts[-1] else parts[1:-1]
    for i, name in enumerate(folders, 1):
        if PRIVATE_NAME.match(name):
            return "/".join(parts[:i + 1]) + "/"
    return None


def more(total, limit=None, indent="  "):
    """The line that says a very long list was cut, and how to see the rest. Empty when nothing was cut."""
    hidden = total - (limit or LIST_LIMIT)
    return [f"{indent}- and {hidden:,} more (add --all to see them)"] if hidden > 0 else []


def safe_address(ip):
    """The address, when it can go in a ready command. Some servers log text sent by the visitor in its place."""
    return ip if re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.:%_-]{0,99}|::[0-9A-Fa-f:.]{0,45}", ip) else None


def show(r):
    return f"line {r.n}: {clean(r.method + ' ' + r.url)} -> {r.status}"


def stamp(d):
    # Month names are written by hand so the system language never changes the report.
    return f"{d.day:02d} {MONTH_NAMES[d.month - 1]} {d.year} {d:%H:%M:%S}"


def short_stamp(d):
    return f"{d.day:02d} {MONTH_NAMES[d.month - 1]} {d:%H:%M:%S}"


def duration(start, end):
    s = int((end - start).total_seconds())
    if s < 1:
        return "less than 1 second"
    parts = []
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute"), (1, "second")):
        q, s = divmod(s, size)
        if q:
            parts.append(count(q, unit))
    return " and ".join(parts[:2])


def count(n, singular, plural=None):
    return f"{n:,} {singular if n == 1 else plural or singular + 's'}"


@lru_cache(maxsize=50000)
def program(agent):
    """Short version of the User-Agent. It is what the visitor CLAIMS to be."""
    agent = agent[:1000]                     # longer than any real one
    if agent == "-":
        return "not given"
    for kind, name, pattern in HEADER_ATTACKS:
        if pattern.search(agent):
            return f"no program name, only attack code: {name}"
    if TOOLS.search(agent) or SCRIPTS.search(agent):
        # Nikto writes the name of each test in the User-Agent. Without it, all of them are one program.
        return clean(re.sub(r"\s{0,5}\((Evasions|Test):[^()]*\)", "", agent), 80)
    system = next((name for key, name in SYSTEMS if key in agent), "")
    for pattern, name in ((r"Edg/(\d+)", "Edge"), (r"OPR/(\d+)", "Opera"), (r"Firefox/(\d+)", "Firefox"),
                          (r"Chrome/(\d+)", "Chrome"), (r"MSIE (\d+)", "Internet Explorer"),
                          (r"Version/(\d+).*Safari", "Safari")):
        m = re.search(pattern, agent)
        if m:
            return f"{name} {m[1]}" + (f" on {system}" if system else "")
    return clean(agent, 80)


# ---------------------------------------------------------------- rules
def biggest_burst(requests, window, key):
    """Largest number of different `key` values inside a time window."""
    queue, inside, best = deque(), Counter(), (0, None, None)
    for r in requests:
        queue.append(r)
        inside[key(r)] += 1
        while (r.when - queue[0].when).total_seconds() > window:
            old = queue.popleft()
            inside[key(old)] -= 1
            if not inside[key(old)]:
                del inside[key(old)]
        if len(inside) > best[0]:
            best = (len(inside), queue[0], r)
    return best


def rule_scan(requests):
    errors = [r for r in requests if r.status in (403, 404) and not r.attacks]
    # If a single program did the scan, leave out the errors of the other programs.
    for agent, _ in Counter(r.agent for r in errors).most_common(1):
        own = [r for r in errors if r.agent == agent]
        if len({r.path for r in own}) >= SCAN_MEDIUM:
            errors = own
    different = len({r.path for r in errors})
    if different < SCAN_MEDIUM:
        return None
    if biggest_burst(errors, SCAN_SLOW_WINDOW, lambda r: r.path)[0] < SCAN_MEDIUM and different < 5 * SCAN_MEDIUM:
        return None
    burst, first, last = biggest_burst(errors, SCAN_WINDOW, lambda r: r.path)
    high = burst >= SCAN_HIGH
    reason = (f"{different:,} different paths returned 404/403; at the peak, "
              f"{burst:,} in {duration(first.when, last.when)}")
    main_agent = Counter(r.agent for r in errors).most_common(1)[0][0]
    if main_agent == DIRB_AGENT:
        reason += ". It claims to be Internet Explorer 6, which is dirb's default identity"
    elif not TOOLS.search(main_agent) and not SCRIPTS.search(main_agent) and high:
        reason += f". It claims to be {program(main_agent)}, but no person browses this fast"
    return Finding("scan", TYPES["scan"], "high" if high else "medium", reason,
                   [errors[0], errors[-1]], {r.n for r in errors})


def rule_tools(requests):
    by_name = defaultdict(list)
    for r in requests:
        m = TOOLS.search(r.agent)
        if m:
            by_name[m[1].lower()].append(r)
    return [Finding("tool", f"{TYPES['tool']}: {program(group[0].agent)}", "high",
                    f"{count(len(group), 'request')} with this name in the User-Agent", group[:1],
                    {r.n for r in group})
            for group in by_name.values()]


def responses_by_path(requests):
    """Every response of each path, from any IP: this is the "normal" used for comparison."""
    baseline = defaultdict(list)
    for r in requests:
        baseline[r.method, r.path].append(r)
    return baseline


def median(values):
    return sorted(values)[len(values) // 2]


def find_signs(kind, group, baseline):
    """Signs that the attack may have worked. The log proves nothing: it only says where to confirm."""
    by_path = defaultdict(list)
    for r in group:
        by_path[r.method, r.path].append(r)
    signs = []
    for key, attacks in by_path.items():
        accepted = [r for r in attacks if r.status in (200, 206)]
        normal = [r for r in baseline.get(key, ()) if not r.attacks]
        normal_sizes = [r.size for r in normal if r.status in (200, 206)]
        attack_sizes = [r.size for r in accepted]

        if kind == "webshell" and accepted:
            signs.append((accepted[0], "the file exists and answered 200"))

        # 1. Response much larger than normal: it may have returned extra data.
        largest = max(accepted, key=lambda r: r.size, default=None)
        if len(normal_sizes) >= 3:
            reference, label = max(normal_sizes), "the largest normal response"
        elif len(attack_sizes) >= 4:
            reference, label = median(attack_sizes), "the typical response to the other attacks"
        else:
            reference = None
        if largest and reference is not None and largest.size > reference * SIZE_JUMP \
                and largest.size - reference >= SIZE_JUMP_MIN:
            signs.append((largest, f"response of {largest.size:,} bytes; {label} "
                                   f"on this path has {reference:,}"))

        # 2. First it broke (5xx), then it answered 200: the attack may have been tuned until it worked.
        error = next((r for r in attacks if r.status >= 500), None)
        later = next((r for r in accepted if error and r.n > error.n), None)
        if later:
            signs.append((later, f"the path returned error {error.status} on line {error.n} and later "
                                 f"answered {later.status} to another attack"))

        # 3. It redirected only for the attack: common when a login is bypassed.
        others = Counter(r.status for r in normal)
        redirected = next((r for r in attacks if r.status in (302, 303)), None)
        if redirected and sum(others.values()) >= 3 and not others[302] + others[303]:
            signs.append((redirected, f"it redirected ({redirected.status}), which no normal request "
                                      "did on this path"))

        # 4. Two alternating responses: typical of true/false questions to the database (blind).
        if kind == "sqli":
            sizes = Counter(attack_sizes).most_common(2)
            if len(sizes) == 2 and sizes[1][1] >= 5 \
                    and sizes[0][1] + sizes[1][1] >= 0.6 * len(attack_sizes):
                (s1, q1), (s2, q2) = sizes
                signs.append((next(r for r in accepted if r.size == s2),
                              f"the responses split into two sizes, {s1:,} ({q1} times) and "
                              f"{s2:,} ({q2} times), as in blind SQL injection"))
    return signs


def rule_attacks(requests, baseline):
    by_kind = defaultdict(list)
    for r in requests:
        for kind in r.attacks:
            by_kind[kind].append(r)
    findings = []
    for kind, group in by_kind.items():
        accepted = [r for r in group if 200 <= r.status < 300]
        reason = f"{count(len(group), 'request matches', 'requests match')} a known pattern of this attack"
        if accepted:
            reason += (f". {len(accepted)} answered with {accepted[0].status}: check by hand, "
                       "because this does not prove it worked")
        else:
            reason += ". None got a success response"
        broke = [r for r in group if r.status >= 500]
        if broke:
            reason += (f". {len(broke)} returned error {broke[0].status} (line {broke[0].n}): "
                       "the request may have affected the application")
        findings.append(Finding(kind, f"Attempt: {ATTACK_NAMES[kind]}", "high" if len(group) > 2 else "medium",
                                reason, (accepted or group)[:2], {r.n for r in group},
                                find_signs(kind, group, baseline)))
    return findings


def is_login(r):
    """An administrator who saves many pages in /admin/... is not trying passwords, so "admin" alone is not enough.
    A 401 without a user name only means that the page asked for one, or that a session expired."""
    if r.status == 401 and r.user not in ("-", ""):
        return True
    if r.method != "POST" or NOT_LOGIN.search(r.path):
        return False
    refused = r.status in (400, 401, 403, 422, 429)
    if RENEWAL.search(r.path) or SESSION.search(r.path):
        return refused
    return bool(LOGIN.search(r.path) or LOGIN_DOOR.search(r.path))


def split_entered(tries, visits):
    """Attempts without the ones that look like somebody who got in: the site sent the visitor to another page, and
    that visitor never came back to the login page. `visits` has every request made to that page."""
    last = {(r.ip, r.agent): r.n for r in visits}
    return [r for r in tries if r.status not in (301, 302, 303) or last[r.ip, r.agent] > r.n]


Login = namedtuple("Login", "ip path tries burst level changed note leak total programs")


def find_logins(requests, everything=None):
    """Login attempts by one address on one page, the normal ones too. `everything` is where to look for a file
    with possible passwords that the address received before trying."""
    groups = defaultdict(list)
    for r in requests:
        if is_login(r):
            groups[r.ip, r.path].append(r)
    logins, visits, leaks = [], defaultdict(list), defaultdict(list)
    for r in everything or requests:
        visits[r.ip, r.path].append(r)
        if r.status in (200, 206) and exposed(r.path):
            leaks[r.ip].append(r)
    leak_lines = defaultdict(list)
    for ip, files in leaks.items():
        files.sort(key=lambda r: r.n)
        leak_lines[ip] = [r.n for r in files]
    for (ip, path), group in groups.items():
        burst = biggest_burst(split_entered(group, visits[ip, path]), LOGIN_WINDOW, lambda r: r.n)[0]
        total, programs = len(group), 1
        if burst < LOGIN_ATTEMPTS:
            # The first 401 only asks for the password, and people behind one address use different programs.
            group = [r for r in group if not r.attacks and (
                r.user not in ("-", "") if r.status == 401 else LOGIN_DOOR.search(path))]
            if not group:
                continue
            by_agent = defaultdict(list)
            for r in group:
                by_agent[r.agent].append(r)
            total, programs = len(group), len(by_agent)
            burst, group = max(((biggest_burst(own, LOGIN_WINDOW, lambda r: r.n)[0], own)
                                for own in by_agent.values()), key=lambda x: x[0])
        level = next(name for minimum, name in LOGIN_LEVELS if burst >= minimum)
        # With 1 or 2 attempts, a different response is just a person who got in.
        changed, note = login_change(group, visits[ip, path]) if burst >= LOGIN_ALERT else (None, "")
        before = bisect_left(leak_lines[ip], group[0].n)
        leak = leaks[ip][before - 1] if before else None
        logins.append(Login(ip, path, group, burst, level, changed, note, leak, total, programs))
    return sorted(logins, key=lambda x: (-x.burst, x.tries[0].n))


Spray = namedtuple("Spray", "path level ips tries changed")


def find_sprays(requests):
    """One password attack split over many addresses, so that each one looks normal. People who really use the site
    also open other pages. Here only addresses whose every request went to that login page are counted.
    A redirect usually means that somebody got in, but a person opens the page before sending the password. An
    address that only sent passwords is counted even then, because many sites also redirect the wrong ones."""
    pages, by_page, visits, opened = defaultdict(set), defaultdict(list), defaultdict(list), set()
    for r in requests:
        pages[r.ip].add(r.path)
        if r.method != "POST":
            opened.add(r.ip)
        visits[r.path].append(r)
    for r in requests:
        if is_login(r) and len(pages[r.ip]) == 1:
            by_page[r.path].append(r)
    sprays = []
    for path, tries in by_page.items():
        entered, stayed = tries, {r.n for r in split_entered(tries, visits[path])}
        tries = [r for r in tries if r.n in stayed or r.ip not in opened]
        burst = biggest_burst(tries, SPRAY_WINDOW, lambda r: r.ip)[0]
        if burst < SPRAY_ATTENTION:
            continue
        usual = Counter(r.status for r in tries).most_common(1)[0][0]
        changed = next((r for r in entered if r.status != usual and r.status in (200, 301, 302, 303)), None)
        sprays.append(Spray(path, "HIGH" if burst >= SPRAY_HIGH else "ATTENTION",
                            list(dict.fromkeys(r.ip for r in tries)), tries, changed))
    return sorted(sprays, key=lambda x: -len(x.ips))


def spray_reason(x):
    """Why it is suspicious, for the PDF and the QA mode."""
    return (f"{count(len(x.tries), 'attempt')} on {clean(x.path, 60)} from {len(x.ips):,} addresses that opened "
            "nothing else on the site" + (f". Line {x.changed.n} answered {x.changed.status}, unlike the others: "
                                          "it may be the login that worked" if x.changed else ""))


def login_change(group, requests):
    """The first response different from the others: (request, what it may mean) or (None, "")."""
    usual = Counter(r.status for r in group).most_common(1)[0][0]
    different = next((r for r in requests if r.n > group[0].n and r.path == group[0].path and r.ip == group[0].ip
                      and r.method == group[0].method and r.status != usual
                      and r.status in (200, 301, 302, 303)), None)
    if different:
        return different, (f"Line {different.n} answered {different.status} instead of {usual}: "
                           "it may be the login that worked")
    first = group[0]
    for i, r in enumerate(group):
        if (r.status, r.size) == (first.status, first.size):
            continue
        if i >= 2 and r.status in (403, 423, 429):
            return r, f"Line {r.n} answered {r.status} instead of {first.status}: it looks like a block"
        if i >= 2 and r.status == first.status and abs(r.size - first.size) >= LOGIN_SIZE_CHANGE:
            return r, (f"Line {r.n} answered {r.size:,} bytes, and the {i} attempts before it got {first.size:,}: "
                       "it may be a login that worked or a block")
        break                # the size changes all the time on this page, so it says nothing
    return None, ""


def rule_bruteforce(requests):
    findings = []
    for x in find_logins(requests):
        if x.burst >= LOGIN_ATTEMPTS:
            reason = f"{count(len(x.tries), 'attempt')} on {clean(x.path, 60)}" + (f". {x.note}" if x.note else "") + login_leak(x)
            findings.append(Finding("bruteforce", TYPES["bruteforce"], "high" if x.burst >= 20 else "medium",
                                    reason, [x.tries[0]] + [x.changed] * bool(x.changed), {r.n for r in x.tries}))
    return findings


def rule_probe(requests):
    group = [r for r in requests if r.status in (301, 302, 400, 401, 403, 404) and PROBE.search(r.path)]
    # /wp-admin sends the site's own administrator to /wp-login.php, so the two count as one.
    different = {PROBE.search(r.path)[1].lower().replace("/wp-login.php", "/wp-admin") for r in group}
    if len(different) < PROBE_MEDIUM:
        return []
    return [Finding("probe", TYPES["probe"], "high" if len(different) >= PROBE_HIGH else "medium",
                    f"asked for {len(different)} paths that bots try on any site, such as admin panels and "
                    "configuration files", group[:2], {r.n for r in group})]


def rule_exposed(requests):
    group = [r for r in requests if r.status in (200, 206) and r.method == "GET" and exposed(r.path)]
    if not group:
        return []
    first_by_path = {}
    for r in group:
        first_by_path.setdefault(r.path, r)
    return [Finding("exposed", TYPES["exposed"], "high",
                    f"{count(len(first_by_path), 'file')} that should not be public "
                    f"{'was' if len(first_by_path) == 1 else 'were'} served",
                    list(first_by_path.values())[:LIST_LIMIT], {r.n for r in group})]


def rule_enumeration(requests):
    number = r"(?<=[/=])\d{1,12}(?=$|[/&?])"
    groups = defaultdict(list)
    for r in requests:
        numbers = list(re.finditer(number, r.url))
        # Going through the pages of a list is what search engines and readers do.
        if numbers and not r.attacks and not PAGING.search(r.url[:numbers[-1].start()]):
            groups[re.sub(number, "N", r.url)].append((int(numbers[-1][0]), r))
    findings = []
    for template, pairs in groups.items():
        group = [r for _, r in pairs]
        if len(group) < ENUM_COUNT:
            continue
        burst = biggest_burst(group, ENUM_WINDOW, lambda r: r.url)[0]
        in_a_row = sum(1 for (x, _), (y, _) in zip(pairs, pairs[1:]) if y - x == 1)
        if burst < ENUM_COUNT or in_a_row < 0.7 * (len(pairs) - 1):
            continue
        ok = sum(1 for r in group if r.status == 200)
        findings.append(Finding(
            "enumeration", TYPES["enumeration"], "medium",
            f"asked for {clean(template, 60)} with {burst:,} numbers in sequence; {ok:,} answered 200",
            [group[0], group[-1]], {r.n for r in group}))
    return findings


def rule_method(requests):
    # 207 is the normal answer of a shared folder (WebDAV), such as Nextcloud.
    group = [r for r in requests if r.method in RARE_METHODS and r.status != 207
             or (r.method == "PUT" and re.search(r"\.(php\d?|phtml|aspx?|jsp|html?|txt)$", r.path, re.I))]
    if not group:
        return []
    names = ", ".join(sorted({r.method for r in group}))
    accepted = [r for r in group if 200 <= r.status < 300]
    return [Finding("method", f"{TYPES['method']}: {names}", "medium",
                    f"{count(len(group), 'request')} with a method that browsers do not use; "
                    + (f"{len(accepted)} accepted by the server" if accepted else "none accepted"),
                    (accepted or group)[:2], {r.n for r in group})]


def rule_volume(requests):
    burst, first, last = biggest_burst(requests, VOLUME_WINDOW, lambda r: r.n)
    if burst < VOLUME_COUNT:
        return []
    return [Finding("volume", "Abnormal request volume", "medium",
                    f"{burst:,} requests in {duration(first.when, last.when)}: a bot, "
                    "a load test or an attempt to take the site down", [first, last], set())]


def rule_agents(requests):
    agents = {program(r.agent): r for r in reversed(requests)}
    if len(agents) < AGENT_ROTATION or len(requests) > 5 * len(agents):
        return []
    return [Finding("agents", "Constant User-Agent rotation", "medium",
                    f"used {len(agents)} identities in {len(requests):,} requests; it may be a disguise "
                    "or a network with many people", list(agents.values())[-2:][::-1], set())]


def investigate(requests, baseline=None):
    if baseline is None:
        baseline = responses_by_path(requests)
    scan = rule_scan(requests)
    findings = [scan] if scan else rule_volume(requests)
    findings += rule_tools(requests) + rule_probe(requests) + rule_attacks(requests, baseline)
    for rule in (rule_bruteforce, rule_enumeration, rule_method, rule_exposed, rule_agents):
        findings += rule(requests)
    return findings


def group_by_ip(requests):
    by_ip = defaultdict(list)
    for r in requests:
        by_ip[r.ip].append(r)
    return by_ip


@lru_cache(maxsize=50000)
def by_hand(agent):
    """True for a browser or a terminal command such as wget: something a person may be driving."""
    if agent == DIRB_AGENT or TOOLS.search(agent) or any(p.search(agent) for _, _, p in HEADER_ATTACKS):
        return False
    return bool(SCRIPTS.search(agent) or re.search(r"Firefox/|Chrome/|Safari/|Edg/|OPR/|MSIE |Trident/", agent))


def find_handover(requests, findings):
    """First request of each hand-driven program after the tools started, or [] when there is no handover."""
    scan_lines = next((f.lines for f in findings if f.kind == "scan"), set())
    scanners = {agent for agent, q in Counter(r.agent for r in requests if r.n in scan_lines).items()
                if q >= SCAN_MEDIUM}
    # sqlmap can call itself Firefox. When most of what a program sent was an attack, it is not a person.
    sent, attacks = Counter(r.agent for r in requests), Counter(r.agent for r in requests if r.attacks)
    scanners |= {agent for agent, q in attacks.items() if q >= SCAN_MEDIUM and q > sent[agent] / 2}
    tools, first = 0, {}
    for r in requests:
        if r.agent in scanners or not by_hand(r.agent):
            tools += bool(TOOLS.search(r.agent) or r.agent in scanners or r.agent == DIRB_AGENT)
        elif tools >= HANDOVER_MIN:
            first.setdefault(program(r.agent), (r, tools))
    return [(r, name, before) for name, (r, before) in first.items()]


def handover_lines(requests, findings):
    handover = find_handover(requests, findings)
    if not handover:
        return []
    out = ["", "  From tool to person",
           "  After the attack tools, a browser or a terminal command showed up at the same address. A person",
           "  may have continued by hand. This is a clue, not proof, because a program can use another name."]
    for r, name, before in handover[:LIST_LIMIT]:
        out += [f"  - {name} shows up after {count(before, 'tool request')}", f"      Evidence: {show(r)}"]
    names, start = {name for _, name, _ in handover}, min(r.n for r, _, _ in handover)
    got = {}
    for r in requests:
        if r.n >= start and r.status in (200, 206) and program(r.agent) in names and by_hand(r.agent) \
                and not r.attacks and not STATIC.search(r.path):
            got.setdefault((r.method, r.path), r)
    if got:
        out.append("    What it opened by hand (code 200)")
        out += [f"    - line {r.n}: {r.method} {clean(r.path, 80)}, with {program(r.agent)}"
                for r in list(got.values())[:LIST_LIMIT]]
        out += more(len(got), indent="    ")
    return out


def find_open_folders(requests):
    """Folders with a sensitive name that answered 200 without an HTTP login."""
    folders = defaultdict(list)
    for r in requests:
        if r.status in (200, 206) and r.user in ("-", "") and not r.attacks and not STATIC.search(r.path):
            folder = private_folder(r.path)
            if folder:
                folders[folder].append(r)
    return folders


def find_fixed(requests):
    """Pages that answered 200 and later only 401/403/404/410: list of (last 200, first refusal)."""
    history = defaultdict(list)
    for r in requests:
        if r.method in ("GET", "HEAD", "POST") and r.url.startswith("/"):
            history[r.method, r.url].append(r)
    fixed = []
    for group in history.values():
        good = [i for i, r in enumerate(group) if r.status in (200, 206)]
        after = group[good[-1] + 1:] if good else []
        if after and all(r.status in (401, 403, 404, 410) for r in after):
            fixed.append((group[good[-1]], after[0]))
    # What mattered most comes first: attacks, sensitive files, sensitive folders.
    return sorted(fixed, key=lambda x: (not x[0].attacks, not sensitive(x[0].path),
                                        not private_folder(x[0].path), x[0].n))


def served(requests):
    """Content the server delivered, without repeats, images or styles."""
    seen = {}
    for r in requests:
        if r.status in (200, 206) and not r.attacks and not STATIC.search(r.path):
            seen.setdefault(r.path, r)
    return sorted(seen.values(), key=lambda r: (not sensitive(r.path), not private_folder(r.path), r.n))


def build_timeline(requests, findings):
    events = {requests[0].n: (requests[0], "first request")}

    def mark(r, text):
        before = events.get(r.n)
        events[r.n] = (r, f"{before[1]}; {text}" if before else text)

    for f in findings:
        if f.kind == "scan":
            mark(f.evidence[0], "scan starts")
            mark(f.evidence[-1], "last error of the scan")
        elif f.kind == "bruteforce":
            mark(f.evidence[0], "login brute force starts")
            if len(f.evidence) > 1:
                mark(f.evidence[1], "different login response, possible login or block")
        elif f.kind != "exposed":            # served files are added just below
            mark(f.evidence[0], f.title[0].lower() + f.title[1:])
            for r in {r.n: r for r, _ in f.signs}.values():
                mark(r, "sign that it worked")
    for x in find_logins(requests):
        if LOGIN_ALERT <= x.burst < LOGIN_ATTEMPTS:         # above that, it is a finding and is already here
            mark(x.tries[0], f"{x.burst} login attempts on {clean(x.path, 60)} start")
            if x.changed:
                mark(x.changed, "different login response, possible login or block")
    for i, (r, name, _) in enumerate(find_handover(requests, findings)):
        mark(r, f"{name} also shows up" if i else f"{name} shows up after the tools, a person may have taken over")
    for r in served(requests):
        if sensitive(r.path):
            mark(r, f"received {clean(r.path, 60)} ({r.size:,} bytes)")
    sent = {e[0].path for e in events.values() if e[0].method == "POST"}
    for r in requests:
        if r.method == "POST" and r.status in (200, 301, 302, 303):
            if r.path not in sent:
                sent.add(r.path)
                mark(r, f"sent data to {clean(r.path, 60)} ({r.status})")
    mark(requests[-1], "last request")
    return sorted(events.values(), key=lambda e: (e[0].when, e[0].n))


# ---------------------------------------------------------------- report
def summary_section(filename, requests, only=None):
    start, end = requests[0].when, requests[-1].when
    out = ["SUMMARY", f"  File:      {clean(filename)}" + (f" (only {clean(only)})" if only else ""),
           f"  Started:   {stamp(start)}", f"  Ended:     {stamp(end)}  ({duration(start, end)})",
           f"  Requests:  {len(requests):,}, from {count(len({r.ip for r in requests}), 'IP')}"]
    codes = Counter(r.status for r in requests).most_common()
    out.append("  Codes:     " + ", ".join(f"{code} ({q:,})" for code, q in codes))
    peak, at_peak = Counter(
        r.when.replace(minute=0, second=0) for r in requests).most_common(1)[0]
    out.append(f"  Peak:      {peak.day:02d} {MONTH_NAMES[peak.month - 1]}, {peak:%H}:00 to {peak:%H}:59, "
               f"with {count(at_peak, 'request')}")
    out.append(f"  Sent:      {sum(r.size for r in requests):,} bytes by the server")
    return out


def confirm_section(found):
    """`found` is a list of (ip, findings)."""
    signs = [(ip, f, r, text) for ip, findings in found for f in findings for r, text in f.signs]
    if not signs:
        return []
    out = ["", f"CONFIRM FIRST: {count(len(signs), 'sign')} that an attack worked",
           "  These are clues, not proof. A block page or an error page can cause the same sign.",
           "  Confirm only if you are authorized to test the site."]
    for ip, f, r, text in signs[:LIST_LIMIT]:
        out += [f"  - {ATTACK_NAMES[f.kind]} on {clean(r.path, 60)}  (IP {clean(ip)})",
                f"      Sign:     {text}", f"      Evidence: {show(r)} ({r.size:,} bytes)"]
    return out + more(len(signs))


def folders_section(requests):
    folders = find_open_folders(requests)
    if not folders:
        return []
    out = ["", f"OPEN FOLDERS WITH A SENSITIVE NAME: {len(folders):,}",
           "  A clue, not proof: the page may only be a login screen. Open each one and check."]
    fixed = {(before.method, before.url) for before, _ in find_fixed(requests)}
    for folder, group in sorted(folders.items(), key=lambda x: x[1][0].n)[:LIST_LIMIT]:
        out += [f"  - {clean(folder, 80)}: {count(len(group), 'request')} answered 200, "
                f"from {count(len({r.ip for r in group}), 'IP')}",
                f"      Evidence: {show(group[0])} ({group[0].size:,} bytes)"]
        if all((r.method, r.url) in fixed for r in group):
            out.append("      Now:      looks closed, see LOOKS FIXED below")
    return out + more(len(folders))


def fixed_section(requests):
    fixed = find_fixed(requests)
    if not fixed:
        return []
    out = ["", f"LOOKS FIXED: {count(len(fixed), 'address', 'addresses')} went from 200 to blocked or gone",
           "  A clue, not proof: a page can also be moved, or only one visitor can be blocked."]
    for before, after in fixed[:LIST_LIMIT]:
        out += [f"  - {clean(before.url, 80)}", f"      Before:   {show(before)}, {stamp(before.when)}",
                f"      After:    {show(after)}, {stamp(after.when)}"]
        if before.ip != after.ip:
            out.append("      Note:     the two requests came from different IPs, so it may be a block by address")
    return out + more(len(fixed))


def line_list(requests):
    """line 5 / lines 5, 8 and 20 / 41 lines, from 4903 to 4943"""
    numbers = [str(r.n) for r in requests]
    if len(numbers) > 10:
        return f"{len(numbers):,} lines, from {numbers[0]} to {numbers[-1]}"
    return ("lines " if len(numbers) > 1 else "line ") + names(numbers)


def login_reason(x):
    reason = f"{count(x.burst, 'attempt')} on {clean(x.path, 60)} within 5 minutes" + (f". {x.note}" if x.note else "")
    return reason + login_leak(x)


def login_leak(x):
    return (f". Before that, the address received {clean(x.leak.path, 60)} (line {x.leak.n}), which may hold "
            "passwords" if x.leak else "")


def login_total(x):
    if x.total <= x.burst:
        return ""
    return f" ({x.total:,} in the whole log" + (f", with {x.programs} different programs)" if x.programs > 1 else ")")


def sprays_section(sprays):
    if not sprays:
        return []
    out = ["", f"PASSWORD ATTACK SPREAD OVER MANY ADDRESSES: {count(len(sprays), 'page')}",
           "  Each address tried only a few times, which looks normal alone. Together they look like one attack.",
           "  A clue, not proof: these addresses came only to this page and opened nothing else."]
    for x in sprays[:LIST_LIMIT]:
        first, last = x.tries[0], x.tries[-1]
        out += [f"  - [{x.level}] {clean(x.path, 60)}: {count(len(x.tries), 'attempt')} from {len(x.ips):,} addresses "
                f"in {duration(first.when, last.when)}",
                f"      Evidence: {line_list(x.tries)}, {stamp(first.when)}, starting with {show(first)}"]
        if x.changed:
            out.append(f"      Changed:  Line {x.changed.n} ({clean(x.changed.ip)}) answered {x.changed.status}, unlike "
                       "the others: it may be the login that worked. Check")
    return out + more(len(sprays))


def logins_section(requests, everything=None):
    logins, sprays = find_logins(requests, everything), find_sprays(everything or requests)
    sprays = [x for x in sprays if any(r.path == x.path for r in requests)]
    if not logins:
        return []
    alerts = sum(x.burst >= LOGIN_ALERT for x in logins)
    out = sprays_section(sprays) + ["", f"LOGIN ATTEMPTS: {count(len(logins), 'case')}, " + (
        f"{alerts:,} above normal" if alerts else "each one normal alone, but see the part above" if sprays
        else "all normal"),
           "  Attempts by one address on one page within 5 minutes. 1 or 2 are normal and are here only for the",
           "  record, 3 to 9 ask for attention, 10 to 19 are high and 20 or more are very high.",
           "  A clue, not proof: people also forget passwords."]
    for x in logins[:LIST_LIMIT]:
        first = x.tries[0]
        out += [f"  - [{x.level}] {clean(x.path, 60)}: {count(x.burst, 'attempt')} by {clean(x.ip)}{login_total(x)}",
                f"      Evidence: {line_list(x.tries)}, {stamp(first.when)}, starting with {first.method} "
                f"-> {first.status} ({first.size:,} bytes)"]
        if x.note:
            out.append(f"      Changed:  {x.note}. Check")
        if x.leak:
            out.append(f"      Before:   the same address received {clean(x.leak.path, 60)} (line {x.leak.n}), "
                       "which may hold passwords")
    return out + more(len(logins))


def findings_lines(findings):
    out = []
    for f in findings:
        out += [f"  - {f.title}  [{f.confidence} confidence]", f"      Why:      {f.reason}"]
        out += [f"      Evidence: {show(r)}" for r in f.evidence]
        out += [f"      SIGN OF SUCCESS, line {r.n}: {text}" for r, text in f.signs]
    return out


def address_section(title, ip, group, findings):
    """Everything about one address: findings, programs, files received and timeline."""
    local = "  (this is the server itself)" if ip == "::1" or ip.startswith("127.") else ""
    out = ["", f"{title}: {clean(ip)}{local}",
           f"  Started:   {stamp(group[0].when)}",
           f"  Ended:     {stamp(group[-1].when)}  ({duration(group[0].when, group[-1].when)})",
           f"  Requests:  {len(group):,}", "", "  What it did"]
    logins = [Finding("logins", "Repeated login attempts", "medium", login_reason(x), x.tries[:10], set(), [])
              for x in find_logins(group) if LOGIN_ALERT <= x.burst < LOGIN_ATTEMPTS]
    out += findings_lines(findings + logins) or ["  No rule matched. This does not guarantee there was no attack."]
    users = sorted({r.user for r in group} - {"-", ""})
    if users:
        out += ["", "  Users given in the HTTP login: " + ", ".join(clean(u, 40) for u in users[:LIST_LIMIT])]
        out += more(len(users))
    out += ["", "  Programs that made the requests",
            "  Each program tells the site its own name (User-Agent). The name can be changed, so it may",
            "  not be true."]
    agents = Counter(program(r.agent) for r in group).most_common()
    out += [f"  - {name}: {count(q, 'request')}" for name, q in agents[:LIST_LIMIT]] + more(len(agents))
    out += handover_lines(group, findings)
    received = served(group)
    if received:
        out += ["", "  What it got from the server (code 200)"]
        for r in received[:LIST_LIMIT]:
            flag = "  <- sensitive" if sensitive(r.path) else \
                "  <- sensitive name" if private_folder(r.path) else ""
            out.append(f"  - {clean(r.path, 80) or '(empty)'}  ({r.size:,} bytes, line {r.n}){flag}")
        out += more(len(received))
    out += ["", "  Timeline"]
    timeline = build_timeline(group, findings)
    for r, text in timeline[:LIST_LIMIT]:
        out.append(f"  {short_stamp(r.when)}  line {r.n}: {text}")
    return out + more(len(timeline))


def secrets_section(requests):
    found = [(r, kinds) for r in requests for kinds in [secret_kinds(r)] if kinds]
    out = ["", f"PASSWORDS, TOKENS AND PERSONAL DATA IN THE URL: {len(found):,}"]
    for r, kinds in found[:LIST_LIMIT]:
        text = r.url if kinds_in(r.url) else "came from " + r.referer
        out.append(f"  - line {r.n}, IP {clean(r.ip)}, {' and '.join(kinds)}: {clean(text)}")
    return out + more(len(found))


def requests_section(requests, show_all, with_ip=False):
    """Request by request. Long runs of plain errors become one line unless show_all is on."""
    out = ["", f"REQUESTS: {len(requests):,}, in order"]
    run = []

    def flush():
        if len(run) >= COLLAPSE and not show_all:
            out.append(f"  ... {len(run):,} plain errors hidden, lines {run[0].n} to {run[-1].n} (use --all to see them)")
        else:
            out.extend(line(r) for r in run)
        run.clear()

    def line(r):
        notes = [ATTACK_NAMES[kind] for kind in r.attacks] + secret_kinds(r)
        if r.status in (200, 206) and sensitive(r.path):
            notes.append("sensitive file")
        who = f"{clean(r.ip)}  " if with_ip else ""
        return (f"  {short_stamp(r.when)}  {who}{show(r)} ({r.size:,} bytes)"
                + (f"  <- {', '.join(notes)}" if notes else ""))
    for r in requests:
        if r.status in (400, 403, 404) and not r.attacks and not secret_kinds(r):
            run.append(r)
        else:
            flush()
            out.append(line(r))
    flush()
    return out


def check_section(filename, line):
    quoted = shlex.quote(filename)
    command = f"zcat -- {quoted} | sed -n '{line}p'" if filename.endswith(".gz") \
        else f"sed -n '{line}p' -- {quoted}"
    return ["", "HOW TO CHECK", "  See any line quoted above by changing the number:",
            "    " + clean(command, 300),
            "  The conclusions are clues. The log does not show the body of POST requests, and the",
            "  program name can be fake."]


def build_report(log):
    requests = log.requests
    by_ip = group_by_ip(requests)
    out = summary_section(log.filename, requests, log.only)
    if log.bad_lines:
        out.append(f"  Warning:   {count(len(log.bad_lines), 'line')} of {log.total:,} not in the expected "
                   f"format; check from line {log.bad_lines[0]}")

    weight = {"high": 3, "medium": 1}
    suspects = []
    for ip, group in by_ip.items():
        findings = investigate(group, log.baseline)
        if findings:
            score = sum(weight[f.confidence] + 3 * bool(f.signs) for f in findings)
            suspects.append((score, ip, group, findings))
    suspects.sort(key=lambda x: (-x[0], -len(x[2])))

    out += confirm_section([(ip, findings) for _, ip, _, findings in suspects])
    out += logins_section(requests) + folders_section(requests) + fixed_section(requests)
    if not suspects:
        out += ["", "SUSPECTS", "  No address is suspicious alone, but see PASSWORD ATTACK SPREAD OVER MANY ADDRESSES above."
                if find_sprays(requests) else "  No rule matched. This does not guarantee there was no attack."]
    if len(suspects) > 1:
        out += ["", f"SUSPECTS: {len(suspects):,}, most serious first"]
        for _, ip, _, findings in suspects[:LIST_LIMIT]:
            out.append(f"  - {clean(ip)}: " + ", ".join(dict.fromkeys(TYPES.get(f.kind, f.title) for f in findings))
                       + (", Repeated login attempts" if any(LOGIN_ALERT <= x.burst < LOGIN_ATTEMPTS
                                                             for x in find_logins(by_ip[ip])) else ""))
        out += more(len(suspects))
        if len(suspects) > MAX_SUSPECTS:
            out.append(f"  Details of the first {MAX_SUSPECTS} below (add --all to see every one).")
    for _, ip, group, findings in suspects[:MAX_SUSPECTS]:
        out += address_section("SUSPECT", ip, group, findings)
    out += secrets_section(requests)

    suspect_ips = {ip for _, ip, _, _ in suspects}
    others = sorted((-len(group), ip) for ip, group in by_ip.items() if ip not in suspect_ips)
    if others:
        out += ["", f"OTHER IPs, NO FINDINGS: {len(others):,}"]
        spread = {ip for x in find_sprays(requests) for ip in x.ips} - suspect_ips
        if spread:
            out.append(f"  {len(spread):,} of them took part in the password attack spread over many addresses.")
        out += [f"  - {clean(ip)}: {count(-q, 'request')}" for q, ip in others[:LIST_LIMIT]] + more(len(others))
    out += check_section(log.filename, suspects[0][3][0].evidence[0].n if suspects else requests[0].n)
    if suspects:
        out += ["", "GO DEEPER"]
        ip = safe_address(suspects[0][1])
        if ip:
            out += ["  Everything the main suspect did, request by request:",
                    f"    {NAME} ip {shlex.quote(ip)} {shlex.quote(log.filename)}"]
        else:
            out += ["  The address of the main suspect has characters that no address has. It may be an attack on",
                    "  whoever copies it, so no ready command is shown. Do not paste it in a terminal."]
    return out


def build_ip_report(log, ip, show_all):
    group = [r for r in log.requests if r.ip == ip]
    if not group:
        sys.exit(f"The address {clean(ip)} is not in this log (or not in this time range).")
    findings = investigate(group, log.baseline)
    out = confirm_section([(ip, findings)])[1:]
    out += address_section("ADDRESS", ip, group, findings)[0 if out else 1:]
    out += logins_section(group) + folders_section(group) + fixed_section(group)
    if any(secret_kinds(r) for r in group):
        out += secrets_section(group)
    return out + requests_section(group, show_all) + check_section(log.filename, group[0].n)


def build_path_report(log, path, show_all):
    base = "/" + unquote(path.partition("?")[0]).strip("/")
    inside = base.rstrip("/") + "/"
    group = [r for r in log.requests if unquote(r.path) == base or unquote(r.path).startswith(inside)]
    if not group:
        sys.exit(f"Nobody asked for {clean(base)} in this log (or in this time range).")
    out = summary_section(log.filename, group, base)
    found = []
    for ip, own in group_by_ip(group).items():
        findings = investigate(own, log.baseline)
        if findings:
            found.append((ip, findings))
    clues = len(out) + 2
    out += confirm_section(found) + logins_section(group, log.requests) + folders_section(group) + fixed_section(group)
    out += ["", "WHAT WAS DONE HERE"]
    for ip, findings in found[:MAX_SUSPECTS]:
        out += [f"  By {clean(ip)}"] + findings_lines(findings)
    out += more(len(found), MAX_SUSPECTS)
    if not found:
        out.append("  No attack pattern found in the addresses requested. This does not guarantee there was no attack."
                   + (" See the parts above." if len(out) > clues else ""))
    out += ["", "WHO CAME HERE"]
    by_ip = sorted(group_by_ip(group).items(), key=lambda x: (-len(x[1]), x[0]))
    for ip, own in by_ip[:LIST_LIMIT]:
        codes = ", ".join(f"{code} ({q:,})" for code, q in Counter(r.status for r in own).most_common())
        out.append(f"  - {clean(ip)}: {count(len(own), 'request')}, codes {codes}, first at {short_stamp(own[0].when)}")
    out += more(len(by_ip))
    received = served(group)
    if received:
        out += ["", "WHAT WAS SERVED (code 200)"]
        out += [f"  - {clean(r.path, 80) or '(empty)'}  ({r.size:,} bytes, line {r.n})"
                + ("  <- sensitive" if sensitive(r.path) else "  <- sensitive name" if private_folder(r.path) else "")
                for r in received[:LIST_LIMIT]] + more(len(received))
    return out + requests_section(group, show_all, with_ip=True) + check_section(log.filename, group[0].n)


def build_secrets_report(log):
    found = [(r, kinds) for r in log.requests for kinds in [secret_kinds(r)] if kinds]
    out = secrets_section(log.requests)[1:]
    if not found:
        return out + ["  Nothing found in the URLs. The log does not show what is sent inside a POST."]
    totals = Counter(kind for _, kinds in found for kind in kinds)
    pages = Counter(r.path for r, _ in found if kinds_in(r.url))
    out += ["", "BY TYPE"] + [f"  - {kind}: {q:,}" for kind, q in totals.most_common()]
    if pages:
        out += ["", "PAGES THAT RECEIVE THEM IN THE URL (fix these first)"]
        out += [f"  - {clean(page, 80)}: {count(q, 'request')}" for page, q in pages.most_common(LIST_LIMIT)]
        out += more(len(pages))
    out += ["", "WHY IT MATTERS",
            "  Anyone who can read the log can read these values. They belong in the body of a POST,",
            "  and the ones shown here should be changed. Values are masked in this report."]
    return out + check_section(log.filename, found[0][0].n)


# ---------------------------------------------------------------- QA mode
Test = namedtuple("Test", "id name type method path")
COLUMNS = list(Test._fields)


def read_tests(filename):
    with open(filename, encoding="utf-8-sig", newline="") as f:
        lines = [line for line in f if line.strip() and not line.lstrip().startswith("#")]
    reader = csv.DictReader(lines, delimiter=";")
    if [c.strip().lower() for c in reader.fieldnames or []] != COLUMNS:
        sys.exit("The first line of the test list must be: " + ";".join(COLUMNS))
    reader.fieldnames = COLUMNS
    tests, seen = [], set()
    for row in reader:
        t = Test(*((row[c] or "").strip() for c in COLUMNS))
        t = t._replace(type=t.type.lower(), method=t.method.upper() or "GET")
        if not t.id or not t.name or not t.path.startswith("/"):
            sys.exit(f"Incomplete test: {t.id or t.name or '?'}. Fill in id, name and a path starting with /")
        if t.type not in TYPES:
            sys.exit(f"Test {t.id}: type '{t.type}' does not exist. Use one of: {', '.join(sorted(TYPES))}")
        if t.id in seen:
            sys.exit(f"The id {t.id} appears twice in the test list.")
        seen.add(t.id)
        tests.append(t)
    if not tests:
        sys.exit("The test list is empty.")
    return tests


def find_trace(test, requests):
    """Log lines that came from this test. The QA-<id> tag in the User-Agent or URL is the reliable way."""
    tag = re.compile(r"QA-" + re.escape(test.id) + r"(?![\w-])", re.I)
    tagged = [r for r in requests if tag.search(r.agent) or tag.search(r.url)]
    if tagged:
        return tagged, True
    target = unquote_plus(test.path)

    def same(r):
        if r.method != test.method:
            return False
        if test.type == "scan":
            return r.path.startswith(test.path)
        return (unquote_plus(r.url) if "?" in target else unquote(r.path)) == target
    return [r for r in requests if same(r)], False


def all_findings(requests, baseline):
    findings = [f for group in group_by_ip(requests).values() for f in investigate(group, baseline)]
    secrets = [r for r in requests if secret_kinds(r)]
    if secrets:
        findings.append(Finding("secret", TYPES["secret"], "high", "", secrets[:1], {r.n for r in secrets}))
    findings += [Finding("bruteforce", "Repeated login attempts", "medium", x.note, x.tries[:1], {r.n for r in x.tries})
                 for x in find_logins(requests) if LOGIN_ALERT <= x.burst < LOGIN_ATTEMPTS]
    findings += [Finding("bruteforce", "Password attack spread over many addresses", "medium", spray_reason(x),
                         x.tries[:1], {r.n for r in x.tries}) for x in find_sprays(requests)]
    for folder, group in find_open_folders(requests).items():
        findings.append(Finding("openfolder", f"{TYPES['openfolder']}: {clean(folder, 60)}", "medium", "",
                                group[:1], {r.n for r in group}))
    return findings


def build_qa_report(log, tests):
    requests, baseline = log.requests, log.baseline
    everything = all_findings(requests, baseline)
    generic = {"scan", "tool", "volume", "agents", "exposed", "secret", "openfolder"}
    totals, details, used, untagged = Counter(), [], set(), False
    for t in tests:
        trace, tagged = find_trace(t, requests)
        lines = {r.n for r in trace}
        used |= lines
        # With the tag, each test is judged alone: 50 wrong passwords from T07 must not
        # make the 5 from T08 look detected.
        findings = all_findings(trace, baseline) if tagged else everything
        right = [f for f in findings if f.kind == t.type and f.lines & lines]
        other = [f for f in findings if f.kind not in generic and f.lines & lines]
        reason = ""
        if not trace:
            status = "NO TRACE"
            reason = ("no log line came from this test. Check that it ran, that it reached this "
                      "server and that this is the right log")
        elif right:
            status = "DETECTED"
        elif other:
            status = "DETECTED AS ANOTHER TYPE"
            reason = "it showed up as: " + ", ".join(sorted({TYPES.get(f.kind, f.title) for f in other}))
        else:
            status = "LOGGED, NO ALERT"
            if t.type in ("bruteforce", "scan", "enumeration", "probe"):
                reason = "it stayed below the rule limit, or was too slow for the rule to notice"
            elif t.method in ("POST", "PUT", "PATCH"):
                reason = "the log records that the request happened, but not what was sent inside it"
            else:
                reason = ("the line does not show the attack. It may have gone in a header the log does "
                          "not record, or it is a pattern the rules do not know")
        totals[status] += 1
        details += [f"  {t.id}  {clean(t.name, 60)}", f"      {status}"]
        if trace:
            untagged = untagged or not tagged
            details.append(f"      Trace:    {count(len(trace), 'line')}"
                           + ("" if tagged else " (matched by path, without the test tag)"))
            best = next((r for r in trace if any(r.n in f.lines for f in right or other)), trace[0])
            details.append(f"      Evidence: {show(best)}")
            for r, text in (sign for f in right or other for sign in f.signs if sign[0].n in lines):
                details.append(f"      SIGN OF SUCCESS, line {r.n}: {text}")
        if reason:
            details.append(f"      Why:      {reason}")
    out = ["QA MODE: what the log showed about your tests", f"  File:    {clean(log.filename)}",
           f"  Result:  {totals['DETECTED']} of {len(tests)} detected"]
    out += [f"  {status}: {q}" for status, q in totals.most_common() if status != "DETECTED"]
    out += ["", "TESTS"] + details
    outside = all_findings([r for r in requests if r.n not in used], baseline)
    if outside:
        out += ["", "FINDINGS OUTSIDE YOUR LIST",
                "  It may be a false alarm, a test you forgot to list or a real attack."]
        out += [f"  - {f.title} [{f.confidence} confidence], {show(f.evidence[0])}" for f in outside[:LIST_LIMIT]]
        out += more(len(outside))
    out += ["", "HOW TO READ",
            "  DETECTED means this tool recognized the attack in the log. It does not mean the company",
            "  got an alert: that depends on its own monitoring tool."]
    if untagged:
        out += ["  To link each line to the right test, run it with the tag in the User-Agent:",
                "    curl -A \"QA-ID\" ...   (replace ID with the test id)"]
    return out


# ---------------------------------------------------------------- command line
# ---------------------------------------------------------------- PDF report
# Written with the standard library only, so there is nothing to install.
# Character widths of the two text fonts every PDF reader has (codes 32 to 255, in 1/1000 of the size).
WIDTHS = {"F1": [int(w) for w in (
    "278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 "
    "556 278 278 584 584 584 556 1015 667 667 722 722 667 611 778 722 278 500 667 556 833 722 778 667 778 "
    "722 667 611 722 667 944 667 667 611 278 278 278 469 556 333 556 556 500 556 556 278 556 556 222 222 "
    "500 222 833 556 556 556 556 333 500 278 556 500 722 500 500 500 334 260 334 584 350 556 350 222 556 "
    "333 1000 556 556 333 1000 667 333 1000 350 611 350 350 222 222 333 333 350 556 1000 333 1000 500 333 "
    "944 350 500 667 278 333 556 556 556 556 260 556 333 737 370 556 584 333 737 333 400 584 333 333 333 "
    "556 537 278 333 333 365 556 834 834 834 611 667 667 667 667 667 667 1000 722 667 667 667 667 278 278 "
    "278 278 722 722 778 778 778 778 778 584 778 722 722 722 722 667 667 611 556 556 556 556 556 556 889 "
    "500 556 556 556 556 278 278 278 278 556 556 556 556 556 556 556 584 611 556 556 556 556 500 556 500 ").split()], "F2": [int(w) for w in (
    "278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 "
    "556 333 333 584 584 584 611 975 722 722 722 722 667 611 778 722 278 556 722 611 833 722 778 667 778 "
    "722 667 611 722 667 944 667 667 611 333 278 333 584 556 333 556 611 556 611 556 333 611 611 278 278 "
    "556 278 889 611 611 611 611 389 556 333 611 556 778 556 556 500 389 280 389 584 350 556 350 278 556 "
    "500 1000 556 556 333 1000 667 333 1000 350 611 350 350 278 278 500 500 350 556 1000 333 1000 556 333 "
    "944 350 500 667 278 333 556 556 556 556 280 556 333 737 370 556 584 333 737 333 400 584 333 333 333 "
    "611 556 278 333 333 365 556 834 834 834 611 722 722 722 722 722 722 1000 722 667 667 667 667 278 278 "
    "278 278 722 722 778 778 778 778 778 584 778 722 722 722 722 667 667 611 556 556 556 556 556 556 889 "
    "556 556 556 556 556 278 278 278 278 611 611 611 611 611 611 611 584 611 611 611 611 611 556 611 556 ").split()], "F3": [600] * 224}
FONTS = {"F1": "Helvetica", "F2": "Helvetica-Bold", "F3": "Courier"}
PAGE_W, PAGE_H, MARGIN = 595, 842, 56         # A4, in points
TEXT_W = PAGE_W - 2 * MARGIN
INK, SOFT, RULE, PANEL = "#17202e", "#566173", "#d5dae1", "#f3f5f8"
BLUE, GRAY = "#2a78d6", "#b4bbc6"
PRIORITY = {1: ("Act now", "#b3261e"), 2: ("Check", "#8a5a00"), 3: ("Monitor", "#566173")}

# What each finding means and what to do about it, for a reader who is not a specialist.
ADVICE = {
    "scan": ("Someone tried many addresses in a row to discover hidden pages and folders.",
             "Limit the number of requests per address, and make sure that nothing private depends on a hidden "
             "address."),
    "tool": ("The visitor identified itself as a program used for security tests or attacks.",
             "Confirm whether this was an authorized test. If it was not, block the address and review what it "
             "received."),
    "probe": ("The visitor asked for addresses that automated attacks try on every site.",
              "Remove admin panels, backups and configuration files from the public site. Blocking the address "
              "helps only for a while."),
    "sqli": ("The requests carried database commands, an attempt to read or change the database.",
             "Use parameterized queries on the pages listed, and give the application's database user only the "
             "permissions it needs."),
    "xss": ("The requests carried script code, an attempt to run it in the browser of other visitors.",
            "Escape everything the page displays that came from a visitor, and add a Content-Security-Policy."),
    "traversal": ("The requests tried to leave the site's folder and read files from the server.",
                  "Do not build file names from what the visitor sends. Accept only names from a fixed list."),
    "phpcgi": ("The requests tried to make PHP run code sent by the visitor (CVE-2012-1823).",
               "Confirm that PHP does not run in the old CGI mode, and update it to a supported version."),
    "command": ("The requests carried system commands, an attempt to run them on the server.",
                "Never pass what the visitor sends to a system command, and update the application."),
    "rfi": ("The requests tried to make the site load and run a file from another server.",
            "Turn off allow_url_include in PHP, and never choose the file to load from what the visitor sends."),
    "nosqli": ("The requests carried database operators, an attempt to get around a login or a search.",
               "Accept only plain text or numbers in these fields, and reject objects and operators."),
    "ssti": ("The requests carried template code, an attempt to run it on the server.",
             "Never build a template from what the visitor sends. Pass that text to the template only as data."),
    "ssrf": ("The requests tried to make the server open an internal address.",
             "Allow only a fixed list of destinations, and block access from the site to internal addresses."),
    "redirect": ("The requests tried to use the site to send visitors to another site, which helps in fraud.",
                 "Redirect only to pages of the site itself or to a fixed list."),
    "code": ("The requests carried program code or serialized objects, an attempt to run them on the server.",
             "Never run or rebuild objects from what the visitor sends, and update the framework and its plugins."),
    "ldap": ("The requests carried directory search symbols, an attempt to get around a login or list users.",
             "Escape the special characters of LDAP in everything the visitor sends."),
    "ssi": ("The requests carried server commands written as page comments.",
            "Turn off server-side includes, or make sure that nothing the visitor sends is written to those pages."),
    "crlf": ("The requests carried line breaks, an attempt to change the server's response.",
             "Remove line breaks from anything that goes into a response header, and update the server."),
    "xxe": ("The requests carried XML entities, an attempt to read files from the server.",
            "Turn off external entities in the program that reads XML."),
    "logpoisoning": ("The visitor sent PHP code in a header, so that it would be written to the log and run later.",
                     "Make sure that no page can load the log files, and keep the logs outside the site's folder."),
    "log4shell": ("The requests carried code that makes old versions of Log4j load and run a program.",
                  "Confirm that Log4j is updated on every server that receives or stores these requests."),
    "shellshock": ("The requests carried code that old versions of Bash run by mistake.",
                   "Confirm that Bash is updated on the server, and turn off CGI pages that are not needed."),
    "webshell": ("The requests tried to use a page that runs commands on the server.",
                 "Check whether the file exists. If it does, treat the server as compromised and investigate "
                 "how it got there."),
    "bruteforce": ("Someone tried to log in many times in a short period.",
                   "Limit login attempts, turn on two-step verification and change the password of any account "
                   "that may have been accessed."),
    "spray": ("Many addresses tried the same login page only a few times each, a way to stay under the limits.",
              "Limit login attempts by account, not only by address. Turn on two-step verification and check in the "
              "application's own records whether a login worked."),
    "logins": ("The same address tried to log in more times than usual. It may be a person who forgot the password.",
               "Confirm in the application's own records whether a login worked. Limit login attempts and turn on "
               "two-step verification."),
    "enumeration": ("The visitor walked through numbers in sequence, a way to open other people's records.",
                    "Check on the server, in every request, that the user is allowed to see that record."),
    "method": ("The visitor used request types that a browser does not use.",
               "Turn off the HTTP methods that the site does not need."),
    "exposed": ("Files that are not normally meant for the public were delivered.",
                "Remove the files from the public site, change any password inside them and check who else "
                "downloaded them."),
    "openfolder": ("Folders whose names suggest private content answered normally. Each one may be only a login "
                   "page.",
                   "Open each folder. If the content is private, require a login or block access on the server."),
    "secret": ("Passwords, tokens or personal data traveled in the address of the page, so they were written to "
               "the log.",
               "Send this data in the body of the request, change the exposed passwords and tokens, and restrict "
               "who can read the logs."),
    "volume": ("The visitor made far more requests than a person could.",
               "Limit the number of requests per address, and confirm that the site stayed available."),
    "agents": ("The visitor kept changing the program name that it presented.",
               "Do not rely on the program name to block visitors. Limit requests by address."),
}
OTHER_ADVICE = ("The requests match a known attack pattern.",
                "Check the pages listed by hand and update the application.")


class Pdf:
    """A small PDF writer: text that wraps, boxes, tables, page numbers and bookmarks."""

    def __init__(self, title, footer):
        self.title, self.footer = title, footer
        self.pages, self.marks = [], []
        self.new_page()

    def new_page(self):
        self.pages.append([])
        self.y = PAGE_H - MARGIN

    def need(self, height):
        if self.y - height < MARGIN + 16:
            self.new_page()

    @staticmethod
    def encode(text):
        return text.encode("cp1252", "replace")

    def width(self, text, font, size):
        return sum(WIDTHS[font][c - 32] for c in self.encode(text) if c >= 32) * size / 1000

    def wrap(self, text, font, size, width):
        lines, line = [], ""
        for word in text.split(" "):
            joined = f"{line} {word}" if line else word
            if self.width(joined, font, size) <= width:
                line = joined
                continue
            if line:
                lines.append(line)
            while self.width(word, font, size) > width:      # a long URL has no space to break at
                cut = len(word)
                while cut > 1 and self.width(word[:cut], font, size) > width:
                    cut -= 1
                lines.append(word[:cut])
                word = word[cut:]
            line = word
        return lines + [line]

    @staticmethod
    def color(value):
        return " ".join(f"{int(value[i:i + 2], 16) / 255:.3f}" for i in (1, 3, 5))

    def put(self, x, y, text, font="F1", size=10, color=INK, page=None):
        data = self.encode(text).replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
        (self.pages[-1] if page is None else page).append(
            f"BT /{font} {size} Tf {self.color(color)} rg {x:.2f} {y:.2f} Td (".encode() + data + b") Tj ET")

    def box(self, x, y, w, h, color):
        self.pages[-1].append(f"{self.color(color)} rg {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f".encode())

    def text(self, text, font="F1", size=10, color=INK, x=0, width=None, after=6):
        leading = round(size * 1.42, 1)
        for line in self.wrap(text, font, size, width or TEXT_W - x):
            self.need(leading)
            self.y -= leading
            self.put(MARGIN + x, self.y + size * 0.3, line, font, size, color)
        self.y -= after

    def heading(self, text, size=17, keep=90, level=0):
        self.need(size + keep)
        self.marks.append((level, text, len(self.pages) - 1, self.y + 4))
        self.text(text, "F2", size, after=6 if size > 12 else 3)

    def bullet(self, text, color=INK):
        self.need(15)
        self.box(MARGIN + 2, self.y - 9, 3, 3, SOFT)
        self.text(text, x=13, color=color, after=3)

    def code(self, lines):
        """Log lines on a light panel. The panel is drawn line by line, so it can cross pages."""
        rows = [part for line in lines for part in self.wrap(line, "F3", 8, TEXT_W - 20)]
        self.need(min(len(rows), 4) * 12 + 8)
        for i, row in enumerate(rows):
            self.need(14)
            self.box(MARGIN, self.y - 12, TEXT_W, 12.3 if i else 16, PANEL)
            self.y -= 12
            self.put(MARGIN + 10, self.y + 3, row, "F3", 8)
        self.box(MARGIN, self.y - 4, TEXT_W, 4.3, PANEL)
        self.y -= 14

    def table(self, header, rows, widths):
        """Each cell is a text or a (text, color) pair, which is written in bold."""
        def draw_header():
            for title, x in zip(header, starts):
                self.put(MARGIN + x, self.y - 10, title, "F2", 8.5, SOFT)
            self.y -= 16
            self.box(MARGIN, self.y, TEXT_W, 0.8, INK)
        starts = [sum(widths[:i]) for i in range(len(widths))]
        self.need(50)
        draw_header()
        for row in rows:
            cells = [(c, INK, "F1") if isinstance(c, str) else (c[0], c[1], "F2") for c in row]
            wrapped = [self.wrap(c, font, 9, w - 10) for (c, _, font), w in zip(cells, widths)]
            height = max(map(len, wrapped)) * 12.5 + 8
            if self.y - height < MARGIN + 16:
                self.new_page()
                draw_header()
            for lines, (_, color, font), x in zip(wrapped, cells, starts):
                for i, line in enumerate(lines):
                    self.put(MARGIN + x, self.y - 13 - 12.5 * i, line, font, 9, color)
            self.y -= height
            self.box(MARGIN, self.y, TEXT_W, 0.5, RULE)
        self.y -= 14

    def output(self):
        """The finished file. The cover has no footer."""
        total = len(self.pages)
        for i, page in enumerate(self.pages[1:], 2):
            number = f"Page {i} of {total}"
            footer = self.wrap(self.footer, "F1", 8, TEXT_W - 90)[0]
            self.put(MARGIN, 34, footer, size=8, color=SOFT, page=page)
            self.put(PAGE_W - MARGIN - self.width(number, "F1", 8), 34, number, size=8, color=SOFT, page=page)

        def string(text):
            return b"<" + (b"\xfe\xff" + text.encode("utf-16-be", "replace")).hex().encode() + b">"
        objects = [b""] * 3                               # 1 catalog, 2 page tree, 3 information

        def add(data):
            objects.append(data)
            return len(objects)
        fonts = " ".join(f"/{key} " + str(add(
            f"<< /Type /Font /Subtype /Type1 /BaseFont /{name} /Encoding /WinAnsiEncoding >>".encode())) + " 0 R"
            for key, name in FONTS.items())
        kids = []
        for page in self.pages:
            data = zlib.compress(b"\n".join(page))
            content = add(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(data) + data + b"\nendstream")
            kids.append(add(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] /Contents {content} 0 R "
                            f"/Resources << /Font << {fonts} >> >> >>".encode()))
        # Bookmarks: level 1 goes inside the last level 0.
        root = add(b"")
        numbers = [add(b"") for _ in self.marks]
        parents, last = [], root
        for (level, *_), number in zip(self.marks, numbers):
            parents.append(last if level else root)
            last = last if level else number
        family = defaultdict(list)
        for number, parent in zip(numbers, parents):
            family[parent].append(number)

        def children(number):
            kin = family[number]
            return f" /First {kin[0]} 0 R /Last {kin[-1]} 0 R /Count {len(kin)}" if kin else ""
        for (_, text, page, y), number, parent in zip(self.marks, numbers, parents):
            kin = family[parent]
            i = kin.index(number)
            objects[number - 1] = (b"<< /Title " + string(text) + (
                f" /Parent {parent} 0 R /Dest [{kids[page]} 0 R /XYZ 0 {y:.0f} 0]" + children(number)
                + (f" /Prev {kin[i - 1]} 0 R" if i else "")
                + (f" /Next {kin[i + 1]} 0 R" if i + 1 < len(kin) else "") + " >>").encode())
        objects[root - 1] = f"<< /Type /Outlines{children(root)} >>".encode()
        objects[0] = f"<< /Type /Catalog /Pages 2 0 R /Outlines {root} 0 R /Lang (en) >>".encode()
        objects[1] = f"<< /Type /Pages /Count {total} /Kids [{' '.join(f'{k} 0 R' for k in kids)}] >>".encode()
        objects[2] = b"<< /Title " + string(self.title) + b" /Producer " + string(f"{NAME} {VERSION}") + b" >>"

        out, offsets = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), []
        for i, data in enumerate(objects, 1):
            offsets.append(len(out))
            out += b"%d 0 obj\n" % i + data + b"\nendobj\n"
        start = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
        out += b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
        out += b"trailer\n<< /Size %d /Root 1 0 R /Info 3 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, start)
        return bytes(out)


Issue = namedtuple("Issue", "kind title priority confidence ips requests reasons evidence signs")


def collect_issues(log):
    """One issue per type of finding, no matter how many addresses did it: (issues, suspects)."""
    by_kind, suspects = defaultdict(list), {}
    for ip, group in group_by_ip(log.requests).items():
        findings = investigate(group, log.baseline)
        if findings:
            suspects[ip] = (group, findings)
        for f in findings:
            by_kind[f.kind].append((ip, f, len(f.lines) or len(group)))
    issues = []
    for kind, found in by_kind.items():
        found.sort(key=lambda x: (not x[1].signs, x[1].confidence != "high", -x[2]))
        signs = [(ip, r, text) for ip, f, _ in found for r, text in f.signs]
        served_attack = kind in ATTACK_NAMES and any(200 <= r.status < 300 for _, f, _ in found for r in f.evidence)
        broke_in = kind == "bruteforce" and any("worked" in f.reason for _, f, _ in found)
        priority = 1 if signs or broke_in or kind == "exposed" else 2 if served_attack or kind in (
            "bruteforce",) or kind == "enumeration" and any(
                r.status == 200 for _, f, _ in found for r in f.evidence) else 3
        evidence = [r for i in range(3) for _, f, _ in found for r in f.evidence[i:i + 1]]
        issues.append(Issue(
            kind, TYPES.get(kind, found[0][1].title), priority,
            "high" if any(f.confidence == "high" for _, f, _ in found) else "medium",
            list(dict.fromkeys(ip for ip, _, _ in found)), sum(q for _, _, q in found),
            [(ip, f"{program(f.evidence[0].agent)}: {f.reason}" if kind == "tool" else f.reason) for ip, f, _ in found],
            list({r.n: r for r in evidence}.values()), signs))

    logins = [x for x in find_logins(log.requests) if LOGIN_ALERT <= x.burst < LOGIN_ATTEMPTS]
    if logins:
        issues.append(Issue(
            "logins", "Repeated login attempts", 1 if any("worked" in x.note for x in logins) else 2, "medium",
            list(dict.fromkeys(x.ip for x in logins)), sum(len(x.tries) for x in logins),
            [(x.ip, login_reason(x)) for x in logins], [r for x in logins for r in x.tries], []))
    sprays = find_sprays(log.requests)
    if sprays:
        issues.append(Issue(
            "spray", "Password attack spread over many addresses", 1 if any(x.changed for x in sprays) else 2,
            "high" if any(x.level == "HIGH" for x in sprays) else "medium",
            list(dict.fromkeys(ip for x in sprays for ip in x.ips)), sum(len(x.tries) for x in sprays),
            [("", spray_reason(x)) for x in sprays],
            [r for x in sprays for r in ([x.changed] if x.changed else []) + x.tries[:10]], []))
    folders = find_open_folders(log.requests)
    if folders:
        group = [r for g in folders.values() for r in g]
        issues.append(Issue("openfolder", "Open folders with a sensitive name", 2, "medium",
                            list(dict.fromkeys(r.ip for r in group)), len(group),
                            [("", f"{clean(folder, 80)} answered {count(len(g), 'request')} with 200")
                             for folder, g in folders.items()], [g[0] for g in folders.values()], []))
    secrets = [r for r in log.requests if secret_kinds(r)]
    if secrets:
        kinds = Counter(kind for r in secrets for kind in secret_kinds(r))
        # An attacker's own test passwords matter less than the ones the site really received.
        real = [r for r in secrets if r.status < 400 and not r.attacks]
        issues.append(Issue("secret", "Passwords, tokens or personal data in the address", 1 if real else 3, "high",
                            list(dict.fromkeys(r.ip for r in real or secrets)), len(secrets),
                            [("", f"{kind}: {count(q, 'request')}") for kind, q in kinds.most_common()],
                            real or secrets, []))
    issues.sort(key=lambda i: (i.priority, not i.signs, i.confidence != "high", -i.requests))
    return issues, suspects


def names(items):
    """a, b and c"""
    items = list(items)
    return " and ".join([", ".join(items[:-1]), items[-1]] if len(items) > 1 else items)


def evidence_line(r):
    text = show(r) + (f" ({r.size:,} bytes)" if r.method == "POST" else "")
    if kinds_in(r.referer) and not kinds_in(r.url):
        text += f", came from {clean(r.referer)}"
    return text


def draw_activity(pdf, requests, suspects):
    """Bars with the number of requests over time, with the suspicious addresses apart."""
    start = requests[0].when
    seconds = int((requests[-1].when - start).total_seconds()) + 1
    if seconds < 3:
        return
    step = next((s for s in (1, 2, 5, 10, 30, 60, 120, 300, 600, 1800, 3600, 7200, 21600, 43200, 86400, 604800)
                 if seconds / s <= 60), seconds // 60 + 1)
    bars = [[0, 0] for _ in range((seconds - 1) // step + 1)]
    for r in requests:
        bars[int((r.when - start).total_seconds()) // step][r.ip not in suspects] += 1
    top = max(map(sum, bars))
    pdf.heading("Activity over time", 12, keep=190)
    pdf.text(f"Number of requests. Each bar covers {duration(start, start + timedelta(seconds=step))}.",
             size=9, color=SOFT, after=8)
    x = MARGIN
    for label, color, shown in (("Suspicious addresses", BLUE, any(b[0] for b in bars)),
                                ("Other addresses", GRAY, any(b[1] for b in bars))):
        if shown:
            pdf.box(x, pdf.y - 8, 8, 8, color)
            pdf.put(x + 13, pdf.y - 7.5, label, size=9)
            x += 30 + pdf.width(label, "F1", 9)
    height, base = 100, pdf.y - 126
    left = MARGIN + pdf.width(f"{top:,}", "F1", 8) + 8
    for value in sorted({0, top // 2, top}):
        y = base + height * value / top
        pdf.box(left, y, PAGE_W - MARGIN - left, 0.5, RULE if value else SOFT)
        pdf.put(left - 6 - pdf.width(f"{value:,}", "F1", 8), y - 3, f"{value:,}", size=8, color=SOFT)
    slot = (PAGE_W - MARGIN - left) / len(bars)
    bar = min(slot * 0.8, 24)
    for i, (bad, other) in enumerate(bars):
        at, h1, h2 = left + slot * i + (slot - bar) / 2, height * bad / top, height * other / top
        if bad:
            pdf.box(at, base + 0.5, bar, max(h1, 0.8), BLUE)
        if other:
            pdf.box(at, base + 0.5 + h1 + (1 if bad else 0), bar, max(h2 - 1, 0.8), GRAY)
    end = stamp(requests[-1].when)
    pdf.put(left, base - 13, stamp(start), size=8, color=SOFT)
    pdf.put(PAGE_W - MARGIN - pdf.width(end, "F1", 8), base - 13, end, size=8, color=SOFT)
    pdf.y = base - 34


def draw_cover(pdf, log, title, client, author):
    with open(log.filename, "rb") as f:
        digest = hashlib.sha256()
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    pdf.marks.append((0, "Cover", 0, PAGE_H))
    pdf.box(0, PAGE_H - 12, PAGE_W, 12, INK)
    pdf.y = PAGE_H - 210
    pdf.text(title, "F2", 32, after=8)
    if client:
        pdf.text(f"Prepared for {client}", size=16, color=SOFT)
    pdf.y = min(pdf.y - 40, 470)
    start, end = log.requests[0].when, log.requests[-1].when
    today = datetime.now()
    facts = [("Prepared by", author), ("Report date", f"{today.day} {MONTH_NAMES[today.month - 1]} {today.year}"),
             ("Period analyzed", f"{stamp(start)} to {stamp(end)} ({start:%z})"),
             ("Scope", f"Only {clean(log.only)}" if log.only else ""),
             ("Log file", clean(os.path.basename(log.filename))), ("SHA-256 of the file", digest.hexdigest())]
    for label, value in facts:
        if value:
            pdf.box(MARGIN, pdf.y, TEXT_W, 0.5, RULE)
            lines = pdf.wrap(value, "F1", 9.5, TEXT_W - 130)
            pdf.put(MARGIN, pdf.y - 17, label, "F2", 9.5, SOFT)
            for i, line in enumerate(lines):
                pdf.put(MARGIN + 130, pdf.y - 17 - 13 * i, line, size=9.5)
            pdf.y -= 27 + 13 * (len(lines) - 1)
    pdf.put(MARGIN, 60, "Confidential. This report contains security information.", size=9, color=SOFT)


def pdf_more(pdf, total):
    if total > LIST_LIMIT:
        pdf.bullet(f"And {total - LIST_LIMIT:,} more. The option --all of {NAME} includes them.")


def draw_address(pdf, ip, group, findings):
    pdf.heading(clean(ip, 60) + ("  (the server itself)" if ip == "::1" or ip.startswith("127.") else ""), 13, 110,
                level=1)
    pdf.text(f"{count(len(group), 'request')}, from {stamp(group[0].when)} to {stamp(group[-1].when)}.", color=SOFT)
    agents = Counter(program(r.agent) for r in group).most_common()
    pdf.table(["Program declared", "Requests"], [[name, f"{q:,}"] for name, q in agents[:LIST_LIMIT]], [403, 80])
    pdf_more(pdf, len(agents))
    handover = find_handover(group, findings)
    if handover:
        pdf.text("A person may have continued by hand", "F2", after=2)
        pdf.text("After the attack tools, programs that a person usually operates showed up at the same address. "
                 "This is a clue, not proof.", after=3)
        for r, name, _ in handover[:LIST_LIMIT]:
            pdf.bullet(f"{name}, first on line {r.n}: {clean(r.method + ' ' + r.url, 90)}.")
        pdf.y -= 8
    received = served(group)
    if received:
        pdf.table(["Content received (code 200)", "Bytes", "Line", "Note"],
                  [[clean(r.path, 120) or "(empty)", f"{r.size:,}", str(r.n),
                    ("Sensitive file", PRIORITY[1][1]) if sensitive(r.path) else
                    ("Sensitive name", PRIORITY[2][1]) if private_folder(r.path) else ""]
                   for r in received[:LIST_LIMIT]], [273, 65, 55, 90])
        pdf_more(pdf, len(received))
    events = build_timeline(group, findings)
    pdf.table(["When", "Line", "What happened"],
              [[short_stamp(r.when), str(r.n), text[0].upper() + text[1:] if not text.startswith(("curl", "wget"))
                else text] for r, text in events[:LIST_LIMIT]], [95, 50, 338])
    pdf_more(pdf, len(events))
    pdf.y -= 8


def build_pdf(log, title, client, author):
    requests = log.requests
    issues, suspects = collect_issues(log)
    fixed = find_fixed(requests)
    pdf = Pdf(title, f"{title} | {client}" if client else title)
    draw_cover(pdf, log, title, client, author)

    # ---- summary
    pdf.new_page()
    pdf.heading("Summary")
    start, end = requests[0].when, requests[-1].when
    ips = len({r.ip for r in requests})
    pdf.text(f"The log covers {duration(start, end)} and has {count(len(requests), 'request')} from "
             f"{count(ips, 'address', 'addresses')}. " + (
                 f"{len(suspects):,} of them showed suspicious behavior." if suspects and ips > 1 else
                 "That address showed suspicious behavior." if suspects else
                 "No address is suspicious alone, but together they look like one password attack." if find_sprays(requests) else
                 "No address matched an attack pattern. This does not guarantee that there was no attack."), size=11)
    urgent = [i for i in issues if i.priority == 1]
    if urgent:
        pdf.text("What needs attention first:", "F2", 11, after=3)
        for issue in urgent:
            if issue.signs:
                text = (f"{issue.title}: {count(len(issue.signs), 'response suggests', 'responses suggest')} that "
                        "the attack may have worked. Confirm by hand.")
            elif issue.kind == "exposed":
                files = list(dict.fromkeys(clean(r.path, 60) for r in issue.evidence))
                text = (f"{issue.title}: {names(files)}." if len(files) <= 6 else
                        f"{issue.title}: {len(files):,} files, all listed in the finding.")
            elif issue.kind in ("bruteforce", "logins", "spray"):
                text = f"{issue.title}: one response was different from the others and may be a login that worked."
            else:
                text = f"{issue.title}: {count(len(issue.evidence), 'request')} accepted by the site."
            pdf.bullet(text)
        pdf.y -= 5
    elif issues:
        pdf.text("Nothing in the log suggests that an attack worked. The points below still deserve a check.", size=11)
    if fixed:
        pdf.text(f"{count(len(fixed), 'address of the site', 'addresses of the site')} stopped answering normally "
                 "during the period, which may be a correction. See Possible corrections.", size=11)
    pdf.y -= 6
    draw_activity(pdf, requests, suspects)
    if issues:
        pdf.heading("Findings at a glance", 12, keep=120)
        pdf.text("Act now: something may have been exposed or accessed. Check: the site answered, so confirm by hand. "
                 "Monitor: an attempt with no sign of success. Confidence is how sure the match with the known "
                 "pattern is.", size=8.5, color=SOFT)
        pdf.table(["#", "Finding", "Priority", "Confidence", "Requests", "Source"],
                  [[str(n), i.title, PRIORITY[i.priority], i.confidence.capitalize(), f"{i.requests:,}",
                    clean(i.ips[0], 40) if len(i.ips) == 1 else count(len(i.ips), "address", "addresses")]
                   for n, i in enumerate(issues, 1)], [22, 186, 62, 66, 57, 90])

    # ---- findings
    if issues:
        pdf.y -= 14
        pdf.heading("Findings", keep=170)
    for n, issue in enumerate(issues, 1):
        label, color = PRIORITY[issue.priority]
        meaning, action = ADVICE.get(issue.kind, OTHER_ADVICE)
        pdf.heading(f"{n}. {issue.title}", 13, keep=130, level=1)
        pdf.text(label, "F2", 9.5, color, after=0)
        pdf.y += 13.5
        pdf.put(MARGIN + pdf.width(label, "F2", 9.5) + 10, pdf.y - 10.7,
                f"{issue.confidence.capitalize()} confidence, {count(issue.requests, 'request')}, from "
                + (names(clean(ip, 40) for ip in issue.ips) if len(issue.ips) < 3 else f"{len(issue.ips):,} addresses"),
                size=9.5, color=SOFT)
        pdf.y -= 20
        pdf.text(meaning)
        for ip, reason in issue.reasons[:LIST_LIMIT]:
            reason = reason if reason.startswith("/") else reason[0].upper() + reason[1:]
            pdf.bullet(f"{clean(ip, 40)}: {reason}." if ip and len(issue.ips) > 1 else f"{reason}.")
        pdf_more(pdf, len(issue.reasons))
        pdf.y -= 5
        if len(issue.ips) > 2 and not issue.reasons[0][0]:
            pdf.text("Addresses: " + names(clean(ip, 40) for ip in issue.ips[:LIST_LIMIT]) + ".")
            pdf_more(pdf, len(issue.ips))
        if issue.signs:
            pdf.text("Signs that it may have worked", "F2", after=2)
            for _, r, text in issue.signs[:LIST_LIMIT]:
                pdf.bullet(f"Line {r.n}, {clean(r.path, 60)}: {text}.")
            pdf_more(pdf, len(issue.signs))
            pdf.y -= 5
        # Files, folders and secrets are listed one by one. For the rest, a few lines stand for all.
        complete = issue.kind in ("openfolder", "exposed", "secret", "logins")
        shown = list({r.n: r for r in [r for _, r, _ in issue.signs] + issue.evidence}.values())
        pdf.need(70)
        pdf.text("Evidence in the log" + ("" if complete else " (examples)"), "F2", after=4)
        pdf.code([evidence_line(r) for r in shown[:LIST_LIMIT if complete else 10]])
        if complete:
            pdf_more(pdf, len(shown))
        pdf.need(45)
        pdf.text("What to do", "F2", after=2)
        pdf.text(action, after=22)

    # ---- logins
    logins = find_logins(requests)
    if logins:
        pdf.heading("Login attempts", keep=130)
        pdf.text("Attempts by one address on one page within 5 minutes. 1 or 2 are normal and are listed only for the "
                 "record. 3 to 9 ask for attention, 10 to 19 are high and 20 or more are very high.")
        pdf.table(["Level", "Page", "Address", "Attempts", "Log lines"],
                  [["Normal" if x.level == "NORMAL" else
                    (x.level.capitalize(), PRIORITY[2 if x.level == "ATTENTION" else 1][1]),
                    clean(x.path, 90), clean(x.ip, 40), f"{x.burst:,}{login_total(x)}",
                    line_list(x.tries).removeprefix("lines ").removeprefix("line ").capitalize()]
                   for x in logins[:LIST_LIMIT]], [68, 140, 105, 90, 80])
        pdf_more(pdf, len(logins))

    # ---- corrections
    if fixed:
        pdf.heading("Possible corrections", keep=130)
        pdf.text("These addresses answered normally and later were blocked or gone. A page can also be moved, or only "
                 "one visitor can be blocked, so confirm each one.")
        pdf.table(["Address", "Before", "After"],
                  [[clean(b.url, 90), f"{b.status} on line {b.n}, {short_stamp(b.when)}",
                    f"{a.status} on line {a.n}, {short_stamp(a.when)}"] for b, a in fixed[:LIST_LIMIT]], [203, 140, 140])
        pdf_more(pdf, len(fixed))

    # ---- addresses
    ranked = sorted(suspects.items(), key=lambda x: (
        -sum(bool(f.signs) for f in x[1][1]), -len(x[1][1]), -len(x[1][0])))
    if ranked:
        pdf.heading("Suspicious addresses", keep=200)
        pdf.text("What each address used, what it received and when. Every program tells the site its own name, and "
                 "that name can be changed. So the program shown here is what the visitor declared, not a certainty.")
        if len(ranked) > MAX_SUSPECTS:
            pdf.text(f"The {MAX_SUSPECTS} addresses with the most serious findings, out of {len(ranked):,}.")
    for ip, (group, findings) in ranked[:MAX_SUSPECTS]:
        draw_address(pdf, ip, group, findings)

    # ---- method
    pdf.heading("How this report was made", keep=130)
    pdf.text(f"The access log was read with {NAME} {VERSION}, which compares each request with known attack patterns. "
             "Every finding shows the number of the log line behind it, so anyone with the file can check it. The "
             "SHA-256 on the cover confirms that it is the same file.")
    pdf.text("Limits", "F2", after=2)
    if log.bad_lines:
        pdf.bullet(f"{count(len(log.bad_lines), 'line')} of {log.total:,} could not be read and "
                   f"{'was' if len(log.bad_lines) == 1 else 'were'} left out, starting at line {log.bad_lines[0]}.")
    pdf.bullet("The findings are clues. An access log alone does not prove that an attack worked.")
    pdf.bullet("The log does not record the content of forms, so some attacks leave no trace in it.")
    pdf.bullet("The program name can be fake, and one address can belong to many people.")
    pdf.bullet("Passwords, tokens and personal data that the tool recognized are masked. No list of names is complete, so "
               "look for others before you share this report.")
    pdf.bullet("The rules cover known attacks. A new or well disguised one may not be in this report.")
    return pdf


def free_name(log_name):
    """lab.log -> lab-report.pdf, or lab-report-2.pdf when the first one already exists."""
    base = re.sub(r"\.(gz|log|txt)$", "", re.sub(r"\.gz$", "", log_name)) + "-report"
    names_to_try = [f"{base}.pdf"] + [f"{base}-{i}.pdf" for i in range(2, 1000)]
    return next((name for name in names_to_try if not os.path.lexists(name)), names_to_try[0])


def write_file(filename, pdf):
    try:
        with open(filename, "xb") as f:
            f.write(pdf.output())
    except FileExistsError:
        sys.exit(f"{filename} already exists. Pick another name so the old one is not lost.")
    except OSError as error:
        sys.exit(f"Could not save the report: {error}")
    return len(pdf.pages)


Log = namedtuple("Log", "filename requests baseline bad_lines total only")
COMMANDS = {}


def command(name, summary, *arguments, description=""):
    """Registers a command. The function gets (log, args) and returns the report as a list of lines.

    Each item of `arguments` is a (names, options) pair passed to argparse add_argument.
    """
    def register(function):
        COMMANDS[name] = (function, summary, arguments, description)
        return function
    return register




def pdf_hint(log, args, ip=None):
    """The command that makes the PDF of this same report, ready to copy."""
    if ip and not safe_address(ip):
        return []
    words = [NAME, "pdf", shlex.quote(log.filename)]
    for option, value in (("--ip", ip), ("--from", args.since), ("--to", args.until and args.until.replace(microsecond=0))):
        words += [option, shlex.quote(str(value))] if value else []
    return ["", "MAKE A PDF", f"    {' '.join(words)}",
            "  Optional, to put names on the cover, add:  --client \"Name\" --author \"Name\""]


@command("report", "full report: suspects, evidence, timeline and secrets (default)",
         (["--ip"], dict(help="only this address (for a deeper look, use the ip command)")),
         (["--tests"], dict(metavar="CSV", help=argparse.SUPPRESS)),        # old name of the qa command
         description="Reads the whole log and says who attacked, when, how and with which evidence.")
def command_report(log, args):
    return build_qa_report(log, read_tests(args.tests)) if args.tests else build_report(log) + pdf_hint(log, args, args.ip)


@command("ip", "one address in depth, request by request",
         (["target"], dict(metavar="ADDRESS", help="IP address, as it appears in the log")),
         description="Shows everything one address did: findings, programs, files received, timeline and "
                     "the list of requests. Runs of plain 400/403/404 errors are hidden unless --all is used.")
def command_ip(log, args):
    return build_ip_report(log, args.target, args.show_all) + pdf_hint(log, args, args.target)


@command("path", "one folder or page in depth: who touched it and how",
         (["target"], dict(metavar="PATH", help="folder or page, e.g. /admin")),
         description="Shows who asked for a folder (and everything inside it) or a page, what was done there "
                     "and what the server delivered.")
def command_path(log, args):
    return build_path_report(log, args.target, args.show_all)


@command("secrets", "only passwords, tokens and personal data in URLs",
         description="Lists every password, token, CPF and email found in URLs, always masked, and the "
                     "pages that receive them.")
def command_secrets(log, args):
    return build_secrets_report(log)


@command("qa", "QA mode: what the log showed about the tests you ran",
         (["target"], dict(metavar="TESTS", help="test list (.csv) with the columns id;name;type;method;path")),
         description="Compares your list of tests with the log. Each test comes out as DETECTED, DETECTED AS "
                     "ANOTHER TYPE, LOGGED, NO ALERT or NO TRACE. Accepted types: " + ", ".join(sorted(TYPES)) + ".")
def command_qa(log, args):
    return build_qa_report(log, read_tests(args.target))


@command("pdf", "the report as a PDF, ready to share",
         (["--client"], dict(metavar="NAME", default="", help='optional: client name for the cover, e.g. "Acme Ltd"')),
         (["--author"], dict(metavar="NAME", default="", help="optional: who prepared the report, for the cover")),
         (["--title"], dict(metavar="TEXT", default="Access log investigation", help="title for the cover")),
         (["--ip"], dict(help="only this address")),
         description="Writes a PDF with a cover, a summary, each finding with evidence and what to do about it, "
                     "and the timeline. Names on the cover are optional. Without -o, the file takes the name of the log and goes to the current "
                     "folder. The secrets it recognizes are masked. Read it before you share it: the findings are clues.")
def command_pdf(log, args):
    filename = args.output or free_name(os.path.basename(log.filename))
    pages = write_file(filename, build_pdf(log, args.title, args.client, args.author))
    args.output = None                       # already written, there is no text report to save
    return [f"PDF report saved to {filename} ({count(pages, 'page')})",
            "Read it before you share it: the findings are clues, and some may need a check by hand."]


def parse_moment(text):
    for layout in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, layout)
        except ValueError:
            pass
    raise argparse.ArgumentTypeError('use the format "2026-12-27 12:40"')


def parse_end(text):
    """A date without the time means the whole day."""
    moment = parse_moment(text)
    return moment + timedelta(days=1, microseconds=-1) if len(text) == 10 else moment


def build_parser():
    parser = argparse.ArgumentParser(
        prog=NAME, formatter_class=argparse.RawDescriptionHelpFormatter,
        usage=f"{NAME} [command] ... LOG",
        description="Reads an Apache/Nginx access log and shows what happened in it, line by line.\n"
                    "It only reads the file: no network access, no changes to the log.",
        epilog=f"""examples:
  {NAME} access.log                       full report
  {NAME} ip 10.0.0.5 access.log           everything one address did
  {NAME} path /admin access.log           everything that happened in one folder
  {NAME} secrets access.log               passwords and tokens left in URLs
  {NAME} qa tests.csv access.log          which of your tests the log showed
  {NAME} pdf access.log                   the report as a PDF
  {NAME} report access.log -o report.md   also save to a file

help for one command:  {NAME} help ip""")
    parser.add_argument("--version", action="version", version=f"{NAME} {VERSION}")
    commands = parser.add_subparsers(dest="command", metavar="command", title="commands")
    for name, (_, summary, arguments, description) in COMMANDS.items():
        sub = commands.add_parser(name, prog=f"{NAME} {name}", help=summary, description=description)
        for names, options in arguments:
            sub.add_argument(*names, **options)
        sub.add_argument("log", metavar="LOG", help="access log (.gz accepted)")
        sub.add_argument("--all", action="store_true", dest="show_all",
                         help=f"cut nothing: every plain error, and lists with more than {LIST_LIMIT} items")
        sub.add_argument("--from", dest="since", metavar="WHEN", type=parse_moment,
                         help='only from this moment on, e.g. "2026-12-27 12:40"')
        sub.add_argument("--to", dest="until", metavar="WHEN", type=parse_end,
                         help='only up to this moment, e.g. "2026-12-27 13:00"')
        sub.add_argument("-o", "--output", metavar="FILE", help="save the report to this file (never overwrites)")
    commands.add_parser("help", prog=f"{NAME} help", help="help for one command, e.g. help ip").add_argument(
        "topic", nargs="?", choices=list(COMMANDS), metavar="COMMAND")
    return parser


def load(filename, only_ip, since, until):
    try:
        everything, bad_lines, total = read_log(filename)
    except (OSError, EOFError) as error:
        sys.exit(f"Could not read the file: {error}")
    if not everything:
        sys.exit("No line in the Apache/Nginx access log format. Is this the right file?")
    everything.sort(key=lambda r: (r.when, r.n))
    # The filters choose what is reported. The "normal" responses always come from the whole log.
    requests = [r for r in everything
                if (not only_ip or r.ip == only_ip)
                and (not since or r.when.replace(tzinfo=None) >= since)
                and (not until or r.when.replace(tzinfo=None) <= until)]
    if not requests:
        sys.exit("No request matches this IP or time filter.")
    return Log(filename, requests, responses_by_path(everything), bad_lines, total,
               f"IP {only_ip}" if only_ip else None)


def save(filename, report):
    try:
        with open(filename, "x", encoding="utf-8") as f:
            f.write(f"# {NAME} report\n\n")
            f.write("".join("    " + line + "\n" if line else "\n" for line in report))
    except FileExistsError:
        sys.exit(f"\n{filename} already exists. Pick another name so the old one is not lost.")
    except OSError as error:
        sys.exit(f"\nCould not save the report: {error}")
    print(f"\nReport saved to {filename}")


def main():
    parser = build_parser()
    words = sys.argv[1:]
    # "watslog access.log" means "watslog report access.log".
    if words and words[0] not in COMMANDS and words[0] not in ("help", "-h", "--help", "--version"):
        words.insert(0, "report")
    args = parser.parse_args(words or ["--help"])
    if args.command == "help":
        parser.parse_args([args.topic, "--help"] if args.topic else ["--help"])
    # Accept the two words in either order: "ip access.log 10.0.0.5", "qa access.log tests.csv".
    target = getattr(args, "target", None)
    if args.command == "qa":
        swapped = args.log.lower().endswith(".csv") and not target.lower().endswith(".csv")
    else:
        swapped = target and os.path.isfile(target) and not os.path.isfile(args.log)
    if swapped:
        args.target, args.log = args.log, target
    if args.show_all:
        global LIST_LIMIT, MAX_SUSPECTS
        LIST_LIMIT = MAX_SUSPECTS = sys.maxsize
    if args.command != "pdf" and (args.output or "").lower().endswith(".pdf"):
        sys.exit(f"For a PDF, use the pdf command: {NAME} pdf {shlex.quote(args.log)} -o {shlex.quote(args.output)}")
    try:
        log = load(args.log, getattr(args, "ip", None), args.since, args.until)
        report = COMMANDS[args.command][0](log, args)
    except (OSError, UnicodeDecodeError) as error:
        sys.exit(f"Could not read the file: {error}")
    print("\n".join(report))
    if args.output:
        save(args.output, report)


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        sys.stderr.close()
    except KeyboardInterrupt:
        sys.exit("\nInterrupted.")
