#!/usr/bin/env python3
"""
FirmwareGuard v3.0 — Advanced Firmware Security Scanner
========================================================
Combines YARA backdoor detection, sensitive file discovery,
credential extraction, and network exposure analysis.
Surpasses firmwalker in depth, accuracy, and reporting.

Run:  python3 firmware_scanner_gui.py
"""

# ── stdlib ────────────────────────────────────────────────────────────────────
import os, re, sys, json, math, gzip, zlib, stat, time, csv, fnmatch
import base64, codecs, hashlib, binascii, subprocess, threading, queue
import concurrent.futures
from pathlib import Path
from datetime import datetime
from collections import defaultdict
from urllib.parse import unquote_to_bytes
from io import StringIO

# ── GUI ───────────────────────────────────────────────────────────────────────
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from tkinter.font import Font

# ── optional YARA ─────────────────────────────────────────────────────────────
try:
    import yara
    YARA_OK = True
except ImportError:
    YARA_OK = False

# ── optional ReportLab ────────────────────────────────────────────────────────
try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib import colors as rl_colors
    from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer,
                                    Table, TableStyle, HRFlowable, PageBreak)
    from reportlab.lib.units import cm
    PDF_OK = True
except ImportError:
    PDF_OK = False


# ═══════════════════════════════════════════════════════════════════════════════
#  THEME CONSTANTS
# ═══════════════════════════════════════════════════════════════════════════════
BG       = "#0b0e14"
BG2      = "#111520"
BG3      = "#1a1f2e"
BORDER   = "#1e2a3a"
ACCENT   = "#00c8ff"
ACCENT2  = "#0077aa"
GREEN    = "#00e676"
AMBER    = "#ffab00"
ORANGE   = "#ff6d00"
RED      = "#ff1744"
PURPLE   = "#bb86fc"
MUTED    = "#4a5568"
FG       = "#cdd6f4"
FG2      = "#8892a4"
MONO     = "Courier New"
SANS     = "Liberation Sans"

SEV_COLOR = {"CRITICAL": RED, "HIGH": ORANGE, "MEDIUM": AMBER, "LOW": GREEN}
SEV_BG    = {"CRITICAL": "#2d0a12", "HIGH": "#2d1800", "MEDIUM": "#2d2200", "LOW": "#0a2d14"}

CAT_COLOR = {
    "auth":    RED,    "ssh_key": RED,    "ssl":    AMBER,
    "wifi":    ORANGE, "vpn":     ORANGE, "config": FG2,
    "cred":    RED,    "network": PURPLE, "service": ACCENT,
}


# ═══════════════════════════════════════════════════════════════════════════════
#  SCANNER CONFIG
# ═══════════════════════════════════════════════════════════════════════════════
class Config:
    MAX_WORKERS        = 8
    SAMPLE_HEAD_BYTES  = 131_072
    SAMPLE_TAIL_BYTES  = 65_536
    SAMPLE_MID_BYTES   = 65_536
    DEEP_READ_TRIGGER  = 15
    FULL_READ_CAP      = 4_194_304
    MIN_REPORT_SCORE   = 30
    WEIGHTS = dict(signature=0.50, entropy=0.15, strings=0.22, permission=0.13)
    ENTROPY_THRESH = dict(arm=7.4, x86=7.3, mips=7.4, unknown=7.6)
    HIGH_ENTROPY_EXT = {
        '.png','.jpg','.jpeg','.gif','.bmp','.ico','.webp','.svg',
        '.squashfs','.gz','.xz','.bz2','.lzma','.zip','.tar',
        '.ttf','.otf','.woff','.woff2',
    }
    FORCE_SCAN_EXT = {
        '.bin','.elf','.so','.ko','.sh','.py','.php','.pl','.rb','.lua',
        '.cfg','.conf','.ini','.xml','.json',
        '.png','.jpg','.jpeg','.gif',
    }
    WHITELIST_NAMES = {
        'ls','cat','grep','awk','sed','cp','mv','rm','mkdir','chmod','chown',
        'ln','tar','gzip','gunzip','mount','umount','df','du','ps','top',
        'kill','ping','ifconfig','route','netstat','vi','sh','ash','bash',
        'echo','printf','find','head','tail','sort','uniq','wc','cut','tr',
        'xargs','touch','date','sleep','sync','reboot','halt','busybox',
        'init','login','su','sudo','passwd','group','shadow','hosts',
        'fstab','inittab','profile','bashrc',
        'dropbear','dbclient','dropbearkey','dropbearconvert','scp',
        'hostapd','wpa_supplicant','wpad','hostapd_cli','wpa_cli',
        'dnsmasq','pppd','pppoe','xl2tpd','strongswan',
        'iwinfo','iw','ip','tc','nft','iptables','ip6tables',
        'udhcpc','udhcpd','odhcp6c','odhcpd',
        'luci','rpcd','ubusd','ubus','uci','logd','netifd','procd',
        'opkg','uclient-fetch','uhttpd','uHTTPd',
        'libc.so','libgcc_s.so','libpthread.so','libm.so',
        'ld-linux.so','ld-musl-mips-sf.so.1','libgcc_s.so.1',
        'libcrypto.so','libssl.so','libz.so','libuci.so','libubox.so',
        'libnl-3.so','libnl-genl-3.so',
    }
    WHITELIST_RE = [
        re.compile(r'^lib.*\.so(\.\d+)*$'),
        re.compile(r'^ld-.*\.so(\.\d+)*$'),
        re.compile(r'.*\.ko$'),
        re.compile(r'.*\.ko\.gz$'),
        re.compile(r'\.control$'),
        re.compile(r'\.list$'),
        re.compile(r'\.conffiles$'),
        re.compile(r'\.ipk$'),
        re.compile(r'^kmod-'),
    ]
    HEURISTIC_RULES = [
        (rb'(?i)root:[^:*!x]{1,50}:0:0:',                    'hardcoded_root_cred',   2),
        (rb'(?i)(password|passwd|pwd)\s*=\s*["\'][^"\']{6,}["\']','hardcoded_password',2),
        (rb'(?i)\bnc\b\s+-[a-z]*e[a-z]*\s+',                 'netcat_reverse_shell',  3),
        (rb'/bin/(?:nc|netcat)',                              'netcat_binary',         2),
        (rb'exec\s+5<>/dev/tcp/',                             'bash_tcp_redirect',     3),
        (rb'telnetd\s+-l\s+/bin/sh',                          'telnet_backdoor',       3),
        (rb'(?i)(?:MIRAI|HTTPFLOOD)',                          'mirai_botnet',          3),
        (rb'backdoor_main|rootkit_init',                      'explicit_backdoor',     3),
        (rb'(?i)c2_server|beacon_interval',                   'c2_comms',              2),
        (rb'/\.ssh/authorized_keys.*echo',                    'ssh_key_inject',        3),
        (rb'echo\s+[A-Za-z0-9+/]{40,}={0,2}\s*\|\s*base64\s+-d','b64_pipe_payload',  2),
        (rb'crontab\s+.*\./[a-z]',                            'hidden_cron',           2),
        (rb'(?i)(wget|curl)\s+http[s]?://\d{1,3}\.\d',       'dl_from_raw_ip',        2),
        (rb'(?i)iptables\s+-F',                               'firewall_flush',        1),
        (rb'(?i)chmod\s+[46]7[57]\s+',                        'chmod_suid',            2),
        (rb'(?i)/etc/passwd\s*>>\s*/etc/passwd',              'passwd_append',         3),
        (rb'(?i)useradd.*-o.*-u\s*0',                         'add_root_user',         3),
    ]
    COMPILED_RULES = [(re.compile(p), lbl, w) for p, lbl, w in HEURISTIC_RULES]


# ═══════════════════════════════════════════════════════════════════════════════
#  ENHANCED YARA RULES
# ═══════════════════════════════════════════════════════════════════════════════
_YARA_SRC = r"""
rule Hardcoded_Credentials {
    meta: description = "Hardcoded credentials" severity = "high"
    strings:
        $r1 = /root:[^:*! ]{1,50}:0:0:/ nocase
        $r2 = /admin:[^:*! ]{1,50}:[0-9]+:/ nocase
        $r3 = /(password|passwd|pwd) *= *["'][a-zA-Z0-9!@#$]{6,}["']/ nocase
        $r4 = /(api_key|token|secret) *= *["'][a-zA-Z0-9]{20,}["']/ nocase
        $r5 = /default_password\s*=/ nocase
    condition: any of them
}
rule Network_Backdoor {
    meta: description = "Network backdoor indicators" severity = "critical"
    strings:
        $nc1 = /nc -[a-z]*e[a-z]* / ascii
        $nc2 = "nc -l -p" ascii
        $ts1 = "telnetd -l /bin/sh" ascii
        $rv2 = "exec 5<>/dev/tcp/" ascii
        $bd1 = "4444" ascii
        $bd2 = "31337" ascii
        $rv1 = "/bin/sh" ascii
        $bd3 = "bash -i >& /dev/tcp" ascii
    condition:
        $bd3 or ($nc1 or $nc2 or $ts1) or (($bd1 or $bd2) and $rv1) or $rv2
}
rule Obfuscated_Payload {
    meta: description = "Encoded or obfuscated payload" severity = "medium"
    strings:
        $b1 = /base64 -d.*(exec|eval|system)/ ascii nocase
        $b2 = /echo [A-Za-z0-9+\/=]{50,} *\| *base64/ ascii
        $h1 = "\\x2f\\x62\\x69\\x6e" ascii
        $h2 = /eval\s*\(\s*base64_decode/ ascii nocase
    condition: any of them
}
rule SSH_Private_Key {
    meta: description = "SSH or TLS private key material embedded" severity = "critical"
    strings:
        $k1 = "-----BEGIN RSA PRIVATE KEY-----" ascii
        $k2 = "-----BEGIN DSA PRIVATE KEY-----" ascii
        $k3 = "-----BEGIN EC PRIVATE KEY-----" ascii
        $k4 = "-----BEGIN OPENSSH PRIVATE KEY-----" ascii
        $k5 = "-----BEGIN PRIVATE KEY-----" ascii
    condition: any of them
}
rule Default_Credentials {
    meta: description = "Known default/weak credentials" severity = "high"
    strings:
        $d1 = "admin:admin" nocase ascii
        $d2 = "root:root" nocase ascii
        $d3 = "admin:password" nocase ascii
        $d4 = "admin:1234" ascii
        $d5 = "guest:guest" nocase ascii
        $d6 = "user:user" nocase ascii
        $d7 = "admin:12345" ascii
        $d8 = "password:password" nocase ascii
    condition: any of them
}
rule Persistence_Mechanism {
    meta: description = "Persistence mechanism" severity = "medium"
    strings:
        $c1 = /crontab.*\/\.[a-z]/ ascii
        $c2 = /echo.*>> *\/etc\/rc\.local/ ascii
        $c3 = /\/etc\/init\.d\/\.[a-z]/ ascii
        $c4 = /\/etc\/rc\.d\/S[0-9]+/ ascii
    condition: any of ($c1, $c2, $c3, $c4)
}
rule Known_Malware {
    meta: description = "Known malware signature" severity = "critical"
    strings:
        $m1 = "MIRAI" nocase ascii
        $m2 = "HTTPFLOOD" ascii
        $m3 = "backdoor_main" ascii
        $m4 = "rootkit_init" ascii
        $m5 = "c2_server" nocase ascii
        $m6 = "gafgyt" nocase ascii
        $m7 = "bashlite" nocase ascii
        $m8 = "ddostf" nocase ascii
    condition: any of them
}
rule Code_Execution {
    meta: description = "Suspicious remote code execution" severity = "medium"
    strings:
        $e1 = /system *\([^)]{0,40}wget[^)]{0,40}\)/ ascii nocase
        $e2 = /system *\([^)]{0,40}curl[^)]{0,40}\)/ ascii nocase
        $e3 = /eval *\( *\$/ ascii
        $e4 = /popen\s*\(\s*"[^"]*sh[^"]*"/ ascii
    condition: any of them
}
rule Telnet_FTP_Service {
    meta: description = "Insecure network service enabled" severity = "high"
    strings:
        $t1 = "telnetd" ascii
        $t2 = "/usr/sbin/telnetd" ascii
        $f1 = "vsftpd" ascii
        $f2 = "proftpd" ascii
        $f3 = "ftpd" ascii
    condition: any of them
}
rule Wget_Curl_Downloader {
    meta: description = "File download from remote host" severity = "medium"
    strings:
        $w1 = /wget\s+http[s]?:\/\// ascii
        $w2 = /curl\s+-[^\s]*\s+http[s]?:\/\// ascii
        $w3 = /busybox\s+wget/ ascii
    condition: any of them
}
"""


# ═══════════════════════════════════════════════════════════════════════════════
#  CORE ENGINE COMPONENTS
# ═══════════════════════════════════════════════════════════════════════════════
class BinaryTriage:
    _MAGIC = {
        b'\x7fELF':'elf', b'MZ':'pe', b'\x1f\x8b':'gzip', b'PK':'zip',
        b'BZh':'bzip2', b'\xfd7zXZ':'xz', b'hsqs':'squashfs',
        b'sqsh':'squashfs_le', b'\x89PNG':'png', b'\xff\xd8\xff':'jpeg',
        b'GIF8':'gif', b'%PDF':'pdf', b'#!':'script',
    }
    _ELF_ARCH = {0x28:'arm', 0xB7:'arm', 0x03:'x86', 0x3E:'x86', 0x08:'mips'}

    def triage(self, hdr):
        ftype = 'unknown'
        for magic, ft in self._MAGIC.items():
            if hdr[:len(magic)] == magic:
                ftype = ft; break
        arch = 'unknown'
        if ftype == 'elf' and len(hdr) >= 19:
            arch = self._ELF_ARCH.get(hdr[18], 'unknown')
        return arch, ftype


class EntropyEngine:
    def __init__(self): self._cache = {}
    def calc(self, data):
        key = hashlib.md5(data[:4096]).hexdigest()
        if key in self._cache: return self._cache[key]
        freq = [0]*256
        for b in data: freq[b] += 1
        n = len(data)
        e = -sum((c/n)*math.log2(c/n) for c in freq if c)
        self._cache[key] = e; return e
    def anomalous(self, data, arch):
        e = self.calc(data)
        thr = Config.ENTROPY_THRESH.get(arch, 7.6)
        return e > thr, e


class DecodeEngine:
    _XOR1 = [0xFF, 0xAA, 0x55, 0x42, 0x37, 0xDE, 0xAD]
    _XORN = [b'KEY', b'PASS', b'DEAD']
    _B64P = [
        re.compile(rb'["\']([A-Za-z0-9+/]{20,}={0,2})["\']'),
        re.compile(rb'echo\s+["\']?([A-Za-z0-9+/]{20,}={0,2})["\']?\s*\|'),
        re.compile(rb'base64\s+-d\s*<<<\s*["\']?([A-Za-z0-9+/]{20,}={0,2})'),
    ]

    def decode_all(self, data):
        out = []
        def add(lbl, d):
            if d and self._ok(d): out.append((lbl, d))
        add('base64', self._b64(data)); add('hex', self._hex(data))
        add('gzip', self._gz(data));    add('zlib', self._zlib(data))
        add('rot13', self._rot13(data)); add('url', self._url(data))
        for k in self._XOR1:
            add(f'xor_{k:02X}', bytes(b ^ k for b in data))
        for k in self._XORN:
            add(f'xor_{k.decode()}', bytes(data[i]^k[i%len(k)] for i in range(len(data))))
        b64 = self._b64(data)
        if b64:
            for k in self._XOR1[:3]:
                add(f'b64+xor_{k:02X}', bytes(b ^ k for b in b64))
        for pat in self._B64P:
            for m in pat.finditer(data):
                try: add('embed_b64', base64.b64decode(m.group(1)))
                except: pass
        return out

    def _b64(self, d):
        for fn in (base64.b64decode, base64.urlsafe_b64decode):
            try: return fn(d, validate=True) if fn==base64.b64decode else fn(d)
            except: pass
        try: return base64.b64decode(d.strip())
        except: return None

    def _hex(self, d):
        try:
            t = re.sub(r'0x|\\x|[^0-9a-fA-F]','',
                       d.decode('utf-8',errors='ignore').replace('0x','').replace('\\x',''))
            if len(t)>=10 and len(t)%2==0: return binascii.unhexlify(t)
        except: return None

    def _gz(self, d):
        if d[:2]!=b'\x1f\x8b': return None
        try: return gzip.decompress(d)
        except: return None

    def _zlib(self, d):
        for w in (15,-15,31,47):
            try: return zlib.decompress(d, w)
            except: pass
        return None

    def _rot13(self, d):
        try:
            t = codecs.decode(d.decode('utf-8',errors='ignore'),'rot13')
            if any(s in t.lower() for s in ('password','backdoor','shell','/bin/sh')):
                return t.encode()
        except: pass
        return None

    def _url(self, d):
        try:
            t = d.decode('utf-8',errors='ignore')
            if '%' in t:
                r = unquote_to_bytes(t)
                if r!=d: return r
        except: pass
        return None

    @staticmethod
    def _ok(d):
        if len(d)<8: return False
        pr = sum(32<=b<127 for b in d[:256])/min(len(d),256)
        return pr>0.45 or d[:4]==b'\x7fELF' or d[:2] in (b'#!',b'PK')


class PermissionAuditor:
    def audit(self, fp):
        try:
            m = fp.stat().st_mode
            flags = []
            if m & stat.S_ISUID: flags.append('SUID')
            if m & stat.S_ISGID: flags.append('SGID')
            if m & stat.S_IWOTH: flags.append('world_writable')
            if (m & stat.S_IXUSR) and fp.suffix in ('.conf','.cfg','.ini','.xml'):
                flags.append('executable_config')
            return {'mode': oct(m&0o7777), 'flags': flags, 'weight': len(flags)}
        except: return {'mode':'?','flags':[],'weight':0}


# ═══════════════════════════════════════════════════════════════════════════════
#  NEW: SENSITIVE FILE SCANNER  (surpasses firmwalker)
# ═══════════════════════════════════════════════════════════════════════════════
class SensitiveFileScanner:
    """
    Finds sensitive files by name/pattern across the extracted firmware.
    Mirrors firmwalker's file search but adds content preview, SHA-256, and
    categorisation by risk level.
    """

    # Exact filename matches  (name, severity, category, description)
    EXACT = [
        ('passwd',               'HIGH',     'auth',    'System password file'),
        ('shadow',               'HIGH',     'auth',    'Shadow password file'),
        ('group',                'MEDIUM',   'auth',    'System group file'),
        ('gshadow',              'MEDIUM',   'auth',    'Shadow group file'),
        ('id_rsa',               'CRITICAL', 'ssh_key', 'SSH RSA private key'),
        ('id_dsa',               'CRITICAL', 'ssh_key', 'SSH DSA private key'),
        ('id_ecdsa',             'CRITICAL', 'ssh_key', 'SSH ECDSA private key'),
        ('id_ed25519',           'CRITICAL', 'ssh_key', 'SSH Ed25519 private key'),
        ('authorized_keys',      'HIGH',     'ssh',     'SSH authorized keys'),
        ('known_hosts',          'LOW',      'ssh',     'SSH known hosts'),
        ('ssh_host_rsa_key',     'CRITICAL', 'ssh_key', 'SSH host RSA key'),
        ('ssh_host_dsa_key',     'CRITICAL', 'ssh_key', 'SSH host DSA key'),
        ('ssh_host_ecdsa_key',   'CRITICAL', 'ssh_key', 'SSH host ECDSA key'),
        ('ssh_host_ed25519_key', 'CRITICAL', 'ssh_key', 'SSH host Ed25519 key'),
        ('wpa_supplicant.conf',  'HIGH',     'wifi',    'WPA supplicant config (may contain PSK)'),
        ('hostapd.conf',         'MEDIUM',   'wifi',    'Hostapd AP configuration'),
        ('resolv.conf',          'LOW',      'network', 'DNS resolver config'),
        ('hosts',                'LOW',      'network', 'Static hostname table'),
        ('inetd.conf',           'HIGH',     'network', 'inetd service configuration'),
        ('proftpd.conf',         'HIGH',     'network', 'ProFTPD configuration'),
        ('vsftpd.conf',          'HIGH',     'network', 'vsftpd configuration'),
        ('sshd_config',          'MEDIUM',   'ssh',     'SSH daemon configuration'),
        ('ssl.conf',             'MEDIUM',   'ssl',     'SSL configuration'),
        ('openssl.cnf',          'MEDIUM',   'ssl',     'OpenSSL configuration'),
        ('ca-certificates.crt',  'LOW',      'ssl',     'CA certificates bundle'),
        ('mosquitto.conf',       'MEDIUM',   'iot',     'MQTT broker configuration'),
        ('mosquitto.passwd',     'HIGH',     'iot',     'MQTT password file'),
    ]

    # Glob patterns  (pattern, severity, category, description)
    GLOBS = [
        ('*.psk',     'HIGH',     'wifi',   'Pre-shared key file'),
        ('*.pem',     'HIGH',     'ssl',    'PEM encoded certificate or key'),
        ('*.key',     'HIGH',     'ssl',    'Private key file'),
        ('*.crt',     'MEDIUM',   'ssl',    'SSL/TLS certificate'),
        ('*.csr',     'MEDIUM',   'ssl',    'Certificate signing request'),
        ('*.p12',     'HIGH',     'ssl',    'PKCS12 certificate+key bundle'),
        ('*.pfx',     'HIGH',     'ssl',    'PFX certificate+key bundle'),
        ('*.ovpn',    'HIGH',     'vpn',    'OpenVPN configuration file'),
        ('*.pptp',    'HIGH',     'vpn',    'PPTP VPN configuration'),
        ('*.conf',    'LOW',      'config', 'Generic configuration file'),
        ('*.cfg',     'LOW',      'config', 'Generic configuration file'),
        ('*.env',     'HIGH',     'config', 'Environment variables file'),
        ('*.secret',  'CRITICAL', 'cred',   'Secret/credential file'),
        ('*.token',   'HIGH',     'cred',   'Token file'),
        ('*.htpasswd','HIGH',     'auth',   'HTTP basic auth password file'),
        ('*.sqlite',  'MEDIUM',   'db',     'SQLite database file'),
        ('*.db',      'MEDIUM',   'db',     'Database file'),
    ]

    MAX_PREVIEW_LINES = 6
    MAX_FILE_SIZE_HASH = 10_000_000

    def scan(self, root_dir, log_cb=None):
        findings = []
        root = Path(root_dir)
        seen = set()

        def add_file(fp, sev, cat, desc):
            key = str(fp)
            if key in seen: return
            seen.add(key)
            try:
                size = fp.stat().st_size
                preview = self._preview(fp)
                sha = (hashlib.sha256(fp.read_bytes()).hexdigest()
                       if size < self.MAX_FILE_SIZE_HASH else 'file_too_large')
                findings.append({
                    'file':     str(fp),
                    'file_name': fp.name,
                    'rel_path': str(fp.relative_to(root)),
                    'severity': sev,
                    'category': cat,
                    'description': desc,
                    'size':     size,
                    'preview':  preview,
                    'sha256':   sha,
                })
                if log_cb:
                    log_cb(f"  [{sev}] {cat.upper():8s} {fp.name}  ({desc})")
            except Exception:
                pass

        # Exact matches
        for name, sev, cat, desc in self.EXACT:
            for fp in root.rglob(name):
                if fp.is_file():
                    add_file(fp, sev, cat, desc)

        # Glob matches
        for pattern, sev, cat, desc in self.GLOBS:
            for fp in root.rglob(pattern):
                if fp.is_file():
                    add_file(fp, sev, cat, desc)

        return findings

    def _preview(self, fp, n=6):
        try:
            with open(fp, 'r', errors='ignore') as fh:
                return [l.rstrip('\n') for l in fh.readlines()[:n]]
        except:
            return []


# ═══════════════════════════════════════════════════════════════════════════════
#  NEW: CREDENTIAL SCANNER
# ═══════════════════════════════════════════════════════════════════════════════
class CredentialScanner:
    """
    Deep-scans text/config files for hardcoded passwords, tokens, API keys,
    and private key material.  Reports file path, line number, and matched value.
    """

    TEXT_EXTS = {
        '.conf', '.cfg', '.ini', '.txt', '.sh', '.py', '.php', '.pl', '.rb',
        '.lua', '.xml', '.json', '.yaml', '.yml', '.env', '.properties',
        '.toml', '.htpasswd', '.service', '.rc', '', '.bashrc', '.profile',
    }

    PATTERNS = [
        # (compiled regex,  label,              severity,  show_group_idx)
        (re.compile(r'(?i)password\s*[=:]\s*["\']?([^\s"\'#\r\n]{4,})'),
                                           'password',       'CRITICAL', 1),
        (re.compile(r'(?i)passwd\s*[=:]\s*["\']?([^\s"\'#\r\n]{4,})'),
                                           'passwd',         'CRITICAL', 1),
        (re.compile(r'(?i)pass\s*[=:]\s*["\']([^"\']{4,})["\']'),
                                           'pass',           'HIGH',     1),
        (re.compile(r'(?i)secret\s*[=:]\s*["\']?([^\s"\'#\r\n]{8,})'),
                                           'secret',         'HIGH',     1),
        (re.compile(r'(?i)api[_-]?key\s*[=:]\s*["\']?([A-Za-z0-9_\-]{16,})'),
                                           'api_key',        'HIGH',     1),
        (re.compile(r'(?i)\btoken\s*[=:]\s*["\']?([A-Za-z0-9_\-\.]{16,})'),
                                           'token',          'HIGH',     1),
        (re.compile(r'(?i)private[_-]?key\s*[=:]\s*["\']?([^\s"\'#\r\n]{8,})'),
                                           'private_key',    'CRITICAL', 1),
        (re.compile(r'(?i)encryption[_-]?key\s*[=:]\s*["\']?([^\s"\'#\r\n]{8,})'),
                                           'encryption_key', 'CRITICAL', 1),
        (re.compile(r'root:[^:*!x ]{1,60}:0:0:'),
                                           'passwd_root',    'HIGH',     0),
        (re.compile(r'admin:[^:*!x ]{1,60}:\d+:\d+:'),
                                           'passwd_admin',   'HIGH',     0),
        (re.compile(r'-----BEGIN.{0,30}PRIVATE KEY-----'),
                                           'pem_private_key','CRITICAL', 0),
        (re.compile(r'(?i)(ssid|wifi[_-]?pass|psk)\s*[=:]\s*["\']?([^\s"\'#\r\n]{4,})'),
                                           'wifi_credential','HIGH',     2),
        (re.compile(r'(?i)mqtt[_-]?(pass|password|user|username)\s*[=:]\s*["\']?([^\s"\'#\r\n]{3,})'),
                                           'mqtt_credential','HIGH',     2),
    ]

    MAX_FILE_SIZE = 1_000_000  # 1 MB
    SKIP_DIRS = {'proc', 'sys', 'dev'}

    def scan(self, root_dir, log_cb=None):
        findings = []
        root = Path(root_dir)
        for fp in root.rglob('*'):
            # Skip device/proc-like dirs
            if any(p in self.SKIP_DIRS for p in fp.parts): continue
            if not fp.is_file(): continue
            if fp.stat().st_size > self.MAX_FILE_SIZE: continue
            ext = fp.suffix.lower()
            if ext not in self.TEXT_EXTS and ext != '': continue
            try:
                content = fp.read_text(errors='ignore')
                lines   = content.splitlines()
                for pat, label, sev, gi in self.PATTERNS:
                    for m in pat.finditer(content):
                        line_no = content[:m.start()].count('\n') + 1
                        try:    val = m.group(gi)[:60] if gi else m.group(0)[:80]
                        except: val = m.group(0)[:80]
                        # Skip obvious placeholders
                        if val.lower() in ('changeme','<password>','yourpassword',
                                           'example','placeholder','xxx','***','...'):
                            continue
                        ctx = lines[line_no-1].strip()[:120] if line_no <= len(lines) else ''
                        findings.append({
                            'file':      str(fp),
                            'file_name': fp.name,
                            'rel_path':  str(fp.relative_to(root)),
                            'severity':  sev,
                            'label':     label,
                            'line':      line_no,
                            'value':     val,
                            'context':   ctx,
                        })
                        if log_cb:
                            log_cb(f"  [{sev}] CRED  {fp.name}:{line_no}  [{label}]")
            except Exception:
                pass
        return findings


# ═══════════════════════════════════════════════════════════════════════════════
#  NEW: NETWORK EXPOSURE SCANNER
# ═══════════════════════════════════════════════════════════════════════════════
class NetworkExposureScanner:
    """
    Identifies hardcoded IPs, insecure protocols (telnet/ftp/tftp),
    embedded web servers, and other network services.
    """

    # Private/special IPs to exclude from "interesting" list
    _EXCLUDE_NETS = re.compile(
        r'^(?:127\.|0\.0\.0\.0|255\.|224\.|239\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)')

    _IP_RE = re.compile(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b')

    # (pattern, label, severity)
    _PROTO_RE = [
        (re.compile(r'(?i)\btelnetd\b'),          'telnetd',   'CRITICAL'),
        (re.compile(r'(?i)\btelnet\b'),            'telnet',    'HIGH'),
        (re.compile(r'(?i)\bvsftpd\b|\bproftpd\b'), 'ftpd',    'HIGH'),
        (re.compile(r'(?i)\bftpd?\b'),             'ftp',       'MEDIUM'),
        (re.compile(r'(?i)\btftpd?\b'),            'tftp',      'MEDIUM'),
        (re.compile(r'(?i)\brshd?\b|\brlogind?\b'),'rsh/rlogin','CRITICAL'),
        (re.compile(r'(?i)\bsnmpd?\b'),            'snmp',      'MEDIUM'),
        (re.compile(r'(?i)\bnfs\b'),               'nfs',       'MEDIUM'),
    ]

    _SERVICE_RE = [
        (re.compile(r'(?i)\buhttpd\b|\blighttpd\b|\bnginx\b|\bapache\b'), 'web_server', 'LOW'),
        (re.compile(r'(?i)\bdropbear\b|\bsshd\b'),                         'ssh_server', 'LOW'),
        (re.compile(r'(?i)\bdnsmasq\b'),                                   'dns_server', 'LOW'),
        (re.compile(r'(?i)\bmosquitto\b'),                                 'mqtt_broker', 'MEDIUM'),
        (re.compile(r'(?i)\bupnpd\b|\bminiupnpd\b'),                       'upnp',       'MEDIUM'),
        (re.compile(r'(?i)\bmdnsd?\b|\bavahi\b'),                          'mdns',       'LOW'),
    ]

    MAX_FILE_SIZE = 2_000_000
    TEXT_EXTS = {'.conf','.cfg','.sh','.py','.lua','.xml','.json','.ini',
                 '.txt','.rc','','.service','.env'}

    def scan(self, root_dir, log_cb=None):
        root = Path(root_dir)
        ips       = {}   # ip -> [files]
        protocols = []
        services  = []
        seen_proto = set()
        seen_svc   = set()

        for fp in root.rglob('*'):
            if not fp.is_file(): continue
            if fp.stat().st_size > self.MAX_FILE_SIZE: continue
            ext = fp.suffix.lower()
            if ext not in self.TEXT_EXTS and ext != '': continue
            try:
                content = fp.read_text(errors='ignore')
                # IPs
                for m in self._IP_RE.finditer(content):
                    ip = m.group(1)
                    parts = ip.split('.')
                    if not all(0 <= int(p) <= 255 for p in parts): continue
                    if self._EXCLUDE_NETS.match(ip): continue
                    if ip not in ips: ips[ip] = []
                    if str(fp) not in ips[ip]: ips[ip].append(str(fp))

                # Protocols
                for pat, label, sev in self._PROTO_RE:
                    key = (str(fp), label)
                    if key not in seen_proto and pat.search(content):
                        seen_proto.add(key)
                        protocols.append({'file': str(fp), 'file_name': fp.name,
                                          'protocol': label, 'severity': sev})
                        if log_cb: log_cb(f"  [{sev}] PROTO {label} in {fp.name}")

                # Services
                for pat, label, sev in self._SERVICE_RE:
                    key = (str(fp), label)
                    if key not in seen_svc and pat.search(content):
                        seen_svc.add(key)
                        services.append({'file': str(fp), 'file_name': fp.name,
                                         'service': label, 'severity': sev})
            except Exception:
                pass

        return {'ips': ips, 'protocols': protocols, 'services': services}


# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN SCANNER  (enhanced to run all modules)
# ═══════════════════════════════════════════════════════════════════════════════
class SmartFirmwareScanner:
    def __init__(self, output_dir='results', log_cb=None, prog_cb=None):
        self.out     = Path(output_dir)
        self.out.mkdir(parents=True, exist_ok=True)
        self.log_cb  = log_cb  or (lambda msg: None)
        self.prog_cb = prog_cb or (lambda d, t: None)
        self.triage  = BinaryTriage()
        self.entropy = EntropyEngine()
        self.decoder = DecodeEngine()
        self.perms   = PermissionAuditor()
        self.yara_rules = self._compile_yara()
        self._results   = []
        self._stats     = defaultdict(int)
        self._lock      = threading.Lock()
        self._sensitive = []
        self._creds     = []
        self._network   = {}

    def scan_firmware(self, fw_path):
        fw = Path(fw_path)
        self.log_cb(f"[*] Extracting: {fw.name}")
        extract = self._extract(fw)
        if not extract:
            return {'error': 'Firmware extraction failed. Is binwalk installed?'}
        return self._scan_tree(extract)

    def scan_directory(self, directory):
        return self._scan_tree(Path(directory))

    def _scan_tree(self, root):
        files = [f for f in root.rglob('*') if f.is_file()]
        total = len(files)
        self._stats['total'] = total
        self.log_cb(f"[*] Queued {total} files for binary analysis")

        done = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=Config.MAX_WORKERS) as ex:
            futs = {ex.submit(self._analyse, fp): fp for fp in files}
            for fut in concurrent.futures.as_completed(futs):
                done += 1
                self.prog_cb(done, total * 4)   # 4 phases total

        # ── Phase 2: Sensitive files ──────────────────────────────────────────
        self.log_cb("[*] Phase 2/4 — Sensitive file discovery...")
        self._sensitive = SensitiveFileScanner().scan(root, self.log_cb)
        self.log_cb(f"[+] Sensitive files found: {len(self._sensitive)}")
        self.prog_cb(total * 2, total * 4)

        # ── Phase 3: Credential extraction ────────────────────────────────────
        self.log_cb("[*] Phase 3/4 — Credential extraction...")
        self._creds = CredentialScanner().scan(root, self.log_cb)
        self.log_cb(f"[+] Credential hits: {len(self._creds)}")
        self.prog_cb(total * 3, total * 4)

        # ── Phase 4: Network exposure ─────────────────────────────────────────
        self.log_cb("[*] Phase 4/4 — Network exposure analysis...")
        self._network = NetworkExposureScanner().scan(root, self.log_cb)
        self.log_cb(f"[+] Hardcoded IPs: {len(self._network.get('ips', {}))}")
        self.log_cb(f"[+] Insecure protocols: {len(self._network.get('protocols', []))}")
        self.log_cb(f"[+] Network services: {len(self._network.get('services', []))}")
        self.prog_cb(total * 4, total * 4)

        return self._build_report()

    def _analyse(self, fp):
        try:
            if self._whitelisted(fp):
                with self._lock: self._stats['wl'] += 1
                return None
            try:
                with open(fp, 'rb') as fh: hdr = fh.read(16)
            except OSError: return None
            arch, ftype = self.triage.triage(hdr)
            ext      = fp.suffix.lower()
            force    = ext in Config.FORCE_SCAN_EXT or ftype in ('elf','script','pe')
            skip_ent = ext in Config.HIGH_ENTROPY_EXT or ftype in (
                'gzip','zip','bzip2','xz','squashfs','squashfs_le')

            sample   = self._read_sample(fp)
            e_flag, e_val = (False, 0.0) if skip_ent else self.entropy.anomalous(sample, arch)
            str_hits = self._string_scan(sample)
            str_w    = sum(h['weight'] for h in str_hits)
            t2_score = (15 if e_flag else 0) + str_w * 8
            if not force and t2_score == 0:
                with self._lock: self._stats['t2_clean'] += 1
                return None

            full      = self._read_full(fp)
            _, e_val  = self.entropy.anomalous(full, arch)
            str_hits  = self._string_scan(full)
            str_w     = sum(h['weight'] for h in str_hits)
            yara_hits = self._yara_scan(full, fp.name)

            decoded_threats = []
            for lbl, dec in self.decoder.decode_all(full):
                dy = self._yara_scan(dec, f'{fp.name}[{lbl}]')
                ds = self._string_scan(dec)
                hw = sum(h['weight'] for h in ds if h['weight'] >= 2)
                if dy or hw >= 2:
                    decoded_threats.append({'method': lbl, 'yara': dy, 'strings': ds[:5]})

            perm   = self.perms.audit(fp)
            sha256 = hashlib.sha256(full).hexdigest()
            score  = self._score(yara_hits, e_val, arch, str_w,
                                  skip_ent, decoded_threats, perm['weight'])
            high_str_w = sum(h['weight'] for h in str_hits if h['weight'] >= 2)
            has_hard   = bool(yara_hits) or bool(decoded_threats) or high_str_w >= 2
            if not has_hard:
                with self._lock: self._stats['fp_sup'] += 1
                return None

            sev = self._sev(score)
            rec = {
                'file': str(fp), 'file_name': fp.name,
                'file_type': ftype, 'architecture': arch,
                'sha256': sha256, 'size_bytes': fp.stat().st_size,
                'threat_score': round(score, 1), 'severity': sev,
                'entropy': round(e_val, 4), 'permissions': perm,
                'yara_matches': yara_hits, 'string_hits': str_hits[:12],
                'decoded_threats': decoded_threats,
                'timestamp': datetime.now().isoformat(),
            }
            with self._lock:
                self._results.append(rec)
                self._stats[f's_{sev}'] += 1
            self.log_cb(f"  [{sev}] {fp.name}  score={score:.1f}  "
                        f"yara={len(yara_hits)}  decoded={len(decoded_threats)}")
            return rec
        except Exception:
            with self._lock: self._stats['err'] += 1
            return None

    def _extract(self, fw):
        dst = self.out / 'extracted'
        dst.mkdir(parents=True, exist_ok=True)
        try:
            r = subprocess.run(['binwalk', '-e', '-C', str(dst), str(fw)],
                               capture_output=True, text=True, timeout=600)
            if r.returncode == 0:
                self.log_cb(f"[+] Extracted → {dst}")
                return dst
            self.log_cb(f"[-] binwalk error: {r.stderr.strip()[:200]}")
        except subprocess.TimeoutExpired:
            self.log_cb("[-] binwalk timed out (>10 min)")
        except FileNotFoundError:
            self.log_cb("[-] binwalk not found.  sudo apt install binwalk")
        return None

    def _read_sample(self, fp):
        try:
            size = fp.stat().st_size
            if size <= Config.SAMPLE_HEAD_BYTES: return fp.read_bytes()
            with open(fp, 'rb') as fh:
                head = fh.read(Config.SAMPLE_HEAD_BYTES)
                fh.seek(size // 2); mid = fh.read(Config.SAMPLE_MID_BYTES)
                fh.seek(max(0, size - Config.SAMPLE_TAIL_BYTES))
                tail = fh.read(Config.SAMPLE_TAIL_BYTES)
            return head + mid + tail
        except OSError: return b''

    def _read_full(self, fp):
        try: return fp.read_bytes()[:Config.FULL_READ_CAP]
        except OSError: return b''

    def _whitelisted(self, fp):
        name = fp.name
        if name in Config.WHITELIST_NAMES: return True
        return any(p.match(name) for p in Config.WHITELIST_RE)

    def _string_scan(self, data):
        hits = []
        for pat, lbl, w in Config.COMPILED_RULES:
            for m in pat.finditer(data):
                hits.append({'label': lbl, 'weight': w, 'offset': m.start(),
                             'snippet': m.group(0)[:80].decode('utf-8', errors='replace')})
        return hits

    def _yara_scan(self, data, label=''):
        if not self.yara_rules: return []
        try:
            matches = []
            for m in self.yara_rules.match(data=data):
                strs = []
                for s in m.strings:
                    for inst in s.instances:
                        raw = inst.matched_data[:80]
                        try: v = raw.decode('utf-8', errors='replace')
                        except: v = raw.hex()
                        strs.append({'id': s.identifier, 'off': inst.offset, 'val': v})
                matches.append({'rule': m.rule,
                                'sev':  m.meta.get('severity', 'medium'),
                                'desc': m.meta.get('description', ''),
                                'strings': strs})
            return matches
        except: return []

    def _score(self, yara, entropy, arch, str_w, skip_ent, decoded, perm_w):
        sig = min(len(yara) / 2.0, 1.0)
        thr = Config.ENTROPY_THRESH.get(arch, 7.6)
        ent = 0.0 if skip_ent else max(0, min((entropy - thr) / 3.0, 1.0))
        s   = min(str_w / 6.0, 1.0)
        p   = min(perm_w / 3.0, 1.0)
        dec = min(len(decoded) / 2.0, 1.0)
        score = (sig * Config.WEIGHTS['signature'] + ent * Config.WEIGHTS['entropy'] +
                 s   * Config.WEIGHTS['strings']   + p   * Config.WEIGHTS['permission']) * 100
        score += dec * 15
        if ent > 0 and sig > 0: score *= 1.15
        return min(score, 100.0)

    @staticmethod
    def _sev(sc):
        if sc >= 80: return 'CRITICAL'
        if sc >= 60: return 'HIGH'
        if sc >= 40: return 'MEDIUM'
        return 'LOW'

    def _compile_yara(self):
        if not YARA_OK: return None
        try:   return yara.compile(source=_YARA_SRC)
        except: return None

    def _build_report(self):
        sorted_r = sorted(self._results, key=lambda x: x['threat_score'], reverse=True)
        sev_c = {s: sum(1 for r in self._results if r['severity'] == s)
                 for s in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')}

        # Compute recon summary
        crit_creds = sum(1 for c in self._creds if c['severity'] == 'CRITICAL')
        high_creds = sum(1 for c in self._creds if c['severity'] == 'HIGH')
        sensitive_by_cat = defaultdict(list)
        for sf in self._sensitive:
            sensitive_by_cat[sf['category']].append(sf)

        proto_counts = defaultdict(int)
        for p in self._network.get('protocols', []):
            proto_counts[p['protocol']] += 1
        svc_names = list({s['service'] for s in self._network.get('services', [])})

        report = {
            'meta': {'tool': 'FirmwareGuard v3.0', 'generated': datetime.now().isoformat()},
            'summary': {
                'total_files':    self._stats['total'],
                'whitelisted':    self._stats['wl'],
                'threats':        len(self._results),
                'fp_suppressed':  self._stats['fp_sup'],
                'errors':         self._stats['err'],
                **sev_c,
            },
            'detections': sorted_r,
            'sensitive_files': self._sensitive,
            'credentials': self._creds,
            'network': {
                'ips':       self._network.get('ips', {}),
                'protocols': self._network.get('protocols', []),
                'services':  self._network.get('services', []),
            },
            'recon_summary': {
                'passwd_files':     len(sensitive_by_cat.get('auth', [])),
                'ssl_certs':        len(sensitive_by_cat.get('ssl', [])),
                'ssh_keys':         len(sensitive_by_cat.get('ssh_key', [])),
                'wifi_configs':     len(sensitive_by_cat.get('wifi', [])),
                'vpn_configs':      len(sensitive_by_cat.get('vpn', [])),
                'config_files':     len(sensitive_by_cat.get('config', [])),
                'credential_hits':  len(self._creds),
                'crit_cred_hits':   crit_creds,
                'high_cred_hits':   high_creds,
                'hardcoded_ips':    len(self._network.get('ips', {})),
                'insecure_protos':  dict(proto_counts),
                'services':         svc_names,
            },
        }

        ts   = datetime.now().strftime('%Y%m%d_%H%M%S')
        jout = self.out / f'static_{ts}.json'
        jout.write_text(json.dumps(report, indent=2, default=str))
        self.log_cb(f"[+] JSON  → {jout}")
        report['_json_path'] = str(jout)

        # CSV export
        cout = self.out / f'static_{ts}.csv'
        self._build_csv(report, cout)
        self.log_cb(f"[+] CSV   → {cout}")
        report['_csv_path'] = str(cout)

        if PDF_OK:
            pout = self.out / f'static_{ts}.pdf'
            try:
                self._build_pdf(report, pout)
                self.log_cb(f"[+] PDF   → {pout}")
                report['_pdf_path'] = str(pout)
            except Exception as e:
                self.log_cb(f"[-] PDF failed: {e}")

        # Log final summary
        rs = report['recon_summary']
        self.log_cb("─" * 60)
        self.log_cb(f"[✓] SCAN COMPLETE")
        self.log_cb(f"    Binary threats : CRITICAL={sev_c['CRITICAL']} HIGH={sev_c['HIGH']} "
                    f"MEDIUM={sev_c['MEDIUM']} LOW={sev_c['LOW']}")
        self.log_cb(f"    Sensitive files: passwd={rs['passwd_files']}  "
                    f"ssl={rs['ssl_certs']}  ssh_keys={rs['ssh_keys']}  "
                    f"wifi={rs['wifi_configs']}")
        self.log_cb(f"    Credentials    : {rs['credential_hits']} hits  "
                    f"({rs['crit_cred_hits']} CRITICAL, {rs['high_cred_hits']} HIGH)")
        self.log_cb(f"    Network        : {rs['hardcoded_ips']} IPs  "
                    f"protocols={list(rs['insecure_protos'].keys())}  "
                    f"services={rs['services']}")
        self.log_cb("─" * 60)

        return report

    def _build_csv(self, report, out_path):
        rows = []
        # Binary detections
        for d in report['detections']:
            rows.append({'type': 'BINARY_THREAT', 'severity': d['severity'],
                         'file': d['file'], 'detail': f"score={d['threat_score']} yara={len(d['yara_matches'])}",
                         'sha256': d['sha256']})
        # Sensitive files
        for sf in report['sensitive_files']:
            rows.append({'type': 'SENSITIVE_FILE', 'severity': sf['severity'],
                         'file': sf['file'], 'detail': sf['description'], 'sha256': sf['sha256']})
        # Credentials
        for cr in report['credentials']:
            rows.append({'type': 'CREDENTIAL', 'severity': cr['severity'],
                         'file': cr['file'],
                         'detail': f"{cr['label']} line={cr['line']}: {cr['context'][:80]}",
                         'sha256': ''})
        # Network
        for pr in report['network']['protocols']:
            rows.append({'type': 'INSECURE_PROTOCOL', 'severity': pr['severity'],
                         'file': pr['file'], 'detail': pr['protocol'], 'sha256': ''})
        with open(out_path, 'w', newline='') as fh:
            w = csv.DictWriter(fh, fieldnames=['type','severity','file','detail','sha256'])
            w.writeheader(); w.writerows(rows)

    def _build_pdf(self, report, out_path):
        doc    = SimpleDocTemplate(str(out_path), pagesize=A4,
                                   leftMargin=2*cm, rightMargin=2*cm,
                                   topMargin=2*cm,  bottomMargin=2*cm)
        styles = getSampleStyleSheet()
        C      = rl_colors
        story  = []
        ts_st  = ParagraphStyle('T', parent=styles['Title'],
                                 fontSize=20, textColor=C.HexColor('#1a1a2e'))
        h1     = ParagraphStyle('H1', parent=styles['Heading1'],
                                 fontSize=13, textColor=C.HexColor('#16213e'), spaceBefore=10)
        h2     = ParagraphStyle('H2', parent=styles['Heading2'],
                                 fontSize=11, textColor=C.HexColor('#1a1a2e'), spaceBefore=6)
        bo     = styles['Normal']
        sm     = ParagraphStyle('S', parent=styles['Normal'], fontSize=8)
        mo     = ParagraphStyle('M', parent=styles['Normal'], fontName='Courier', fontSize=8)
        SC     = {'CRITICAL': C.HexColor('#c0392b'), 'HIGH': C.HexColor('#e67e22'),
                  'MEDIUM':   C.HexColor('#d4ac0d'),  'LOW':  C.HexColor('#27ae60')}
        def hr():    return HRFlowable(width='100%', thickness=0.5, color=C.HexColor('#cccccc'), spaceAfter=4)
        def sp(n=6): return Spacer(1, n)

        story += [
            Paragraph('FirmwareGuard v3.0 — Firmware Security Report', ts_st), sp(2),
            Paragraph(f"Generated: {report['meta']['generated']}", sm),
            hr(), sp(6),
        ]

        # ── Executive summary ──────────────────────────────────────────────────
        s  = report['summary']
        rs = report['recon_summary']
        story.append(Paragraph('Executive Summary', h1))
        td = [['Metric', 'Value'],
              ['Total Files Scanned', str(s['total_files'])],
              ['Binary Threats (CRITICAL)', str(s['CRITICAL'])],
              ['Binary Threats (HIGH)', str(s['HIGH'])],
              ['Binary Threats (MEDIUM)', str(s['MEDIUM'])],
              ['Binary Threats (LOW)', str(s['LOW'])],
              ['Sensitive Files Found', str(len(report['sensitive_files']))],
              ['Credential Hits', str(rs['credential_hits'])],
              ['Hardcoded IPs', str(rs['hardcoded_ips'])],
              ['Insecure Protocols', ', '.join(rs['insecure_protos'].keys()) or 'None'],
              ['Network Services', ', '.join(rs['services']) or 'None']]
        t = Table(td, colWidths=[9*cm, 7*cm])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), C.HexColor('#1a1a2e')),
            ('TEXTCOLOR',  (0,0), (-1,0), C.white),
            ('FONTNAME',   (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE',   (0,0), (-1,-1), 9),
            ('GRID',       (0,0), (-1,-1), 0.3, C.HexColor('#aaaaaa')),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [C.HexColor('#f5f5f5'), C.white])]))
        story += [t, sp(12)]

        # ── Sensitive files ────────────────────────────────────────────────────
        if report['sensitive_files']:
            story += [PageBreak(), Paragraph('Sensitive Files', h1), sp(4)]
            sfrows = [['Severity', 'Category', 'File', 'Description']]
            for sf in report['sensitive_files']:
                sfrows.append([sf['severity'], sf['category'], sf['file_name'], sf['description']])
            sft = Table(sfrows, colWidths=[2*cm, 3*cm, 7*cm, 5*cm])
            sft.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), C.HexColor('#1a1a2e')),
                ('TEXTCOLOR',  (0,0), (-1,0), C.white),
                ('FONTNAME',   (0,0), (-1,0), 'Helvetica-Bold'),
                ('FONTSIZE',   (0,0), (-1,-1), 7),
                ('GRID',       (0,0), (-1,-1), 0.3, C.HexColor('#aaaaaa')),
                ('ROWBACKGROUNDS', (0,1), (-1,-1), [C.HexColor('#fff0f0'), C.white])]))
            story += [sft, sp(8)]

        # ── Credentials ────────────────────────────────────────────────────────
        if report['credentials']:
            story += [Paragraph('Hardcoded Credentials', h1), sp(4)]
            crrows = [['Severity', 'Type', 'File', 'Line', 'Context']]
            for cr in report['credentials'][:50]:
                crrows.append([cr['severity'], cr['label'], cr['file_name'],
                               str(cr['line']), cr['context'][:60]])
            crt = Table(crrows, colWidths=[2*cm, 3.5*cm, 5*cm, 1.5*cm, 5*cm])
            crt.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), C.HexColor('#1a1a2e')),
                ('TEXTCOLOR',  (0,0), (-1,0), C.white),
                ('FONTNAME',   (0,0), (-1,0), 'Helvetica-Bold'),
                ('FONTSIZE',   (0,0), (-1,-1), 7),
                ('GRID',       (0,0), (-1,-1), 0.3, C.HexColor('#aaaaaa')),
                ('ROWBACKGROUNDS', (0,1), (-1,-1), [C.HexColor('#fff5e0'), C.white])]))
            story += [crt, sp(8)]

        # ── Binary threat detections ───────────────────────────────────────────
        story += [PageBreak(), Paragraph('Binary Threat Detections (YARA + Heuristic)', h1), sp(4)]
        if not report['detections']:
            story.append(Paragraph('No binary threats detected.', bo))
        else:
            for idx, d in enumerate(report['detections'], 1):
                sev = d['severity']; clr = SC[sev]
                ht  = Table([[Paragraph(f'<b>#{idx} [{sev}] {d["file_name"]}</b>', bo),
                               Paragraph(f'<b>Score: {d["threat_score"]}</b>', bo)]],
                             colWidths=[12*cm, 4*cm])
                ht.setStyle(TableStyle([
                    ('BACKGROUND', (0,0), (-1,-1), clr),
                    ('TEXTCOLOR',  (0,0), (-1,-1), C.white),
                    ('FONTNAME',   (0,0), (-1,-1), 'Helvetica-Bold'),
                    ('PADDING',    (0,0), (-1,-1), 5)]))
                rows = [['File', d['file']], ['Type/Arch', f"{d['file_type']}/{d['architecture']}"],
                        ['SHA-256', d['sha256']], ['Size', f"{d['size_bytes']:,} bytes"],
                        ['Entropy', str(d['entropy'])],
                        ['Perms', f"{d['permissions']['mode']}  {', '.join(d['permissions']['flags']) or 'none'}"]]
                dt2 = Table(rows, colWidths=[3*cm, 13*cm])
                dt2.setStyle(TableStyle([
                    ('FONTSIZE', (0,0), (-1,-1), 8), ('FONTNAME', (0,0), (0,-1), 'Helvetica-Bold'),
                    ('GRID', (0,0), (-1,-1), 0.3, C.HexColor('#cccccc')),
                    ('ROWBACKGROUNDS', (0,0), (-1,-1), [C.HexColor('#f9f9f9'), C.white])]))
                story += [ht, dt2]
                if d['yara_matches']:
                    story += [sp(3), Paragraph('<b>YARA Matches</b>', sm)]
                    for ym in d['yara_matches']:
                        story.append(Paragraph(f"• <b>{ym['rule']}</b> [{ym['sev']}] {ym['desc']}", sm))
                if d['string_hits']:
                    story += [sp(3), Paragraph('<b>Heuristic Hits</b>', sm)]
                    for sh in d['string_hits'][:5]:
                        story.append(Paragraph(f"• [{sh['label']}] w={sh['weight']}  {sh['snippet'][:70]}", sm))
                story.append(sp(10))
        story += [hr(), Paragraph(
            'FirmwareGuard v3.0 | All SHA-256 hashes computed at scan time. '
            'Manual verification of flagged items is recommended.', sm)]
        doc.build(story)


# ═══════════════════════════════════════════════════════════════════════════════
#  GUI — BROWSE DIALOG
# ═══════════════════════════════════════════════════════════════════════════════
class BrowseDialog:
    def __init__(self, parent):
        self.result = 'file'
        dlg = tk.Toplevel(parent)
        dlg.title("Browse — Select Type")
        dlg.configure(bg=BG2)
        dlg.resizable(False, False)
        dlg.grab_set()
        dlg.transient(parent)

        tk.Label(dlg, text="What would you like to open?",
                 font=Font(family=MONO, size=10, weight='bold'),
                 fg=FG, bg=BG2, pady=12, padx=20).pack()

        sep = tk.Frame(dlg, bg=BORDER, height=1)
        sep.pack(fill='x', padx=16)

        row = tk.Frame(dlg, bg=BG2)
        row.pack(pady=14, padx=20)

        def pick(val): self.result = val; dlg.destroy()

        tk.Button(row, text="📦  Firmware Image\n(.bin / .img / .fw …)",
                  font=Font(family=MONO, size=9),
                  fg=FG, bg=BG3, activebackground=ACCENT2, activeforeground=FG,
                  relief='flat', bd=0, cursor='hand2', width=22, pady=12,
                  command=lambda: pick('file')).pack(side='left', padx=(0, 8))

        tk.Button(row, text="📂  Extracted Directory\n(already unpacked FS)",
                  font=Font(family=MONO, size=9),
                  fg=FG, bg=BG3, activebackground=ACCENT2, activeforeground=FG,
                  relief='flat', bd=0, cursor='hand2', width=22, pady=12,
                  command=lambda: pick('dir')).pack(side='left')

        tk.Button(dlg, text="Cancel", font=Font(family=MONO, size=8),
                  fg=FG2, bg=BG2, relief='flat', bd=0, cursor='hand2',
                  command=dlg.destroy).pack(pady=(0, 10))

        parent.update_idletasks()
        px, py = parent.winfo_x(), parent.winfo_y()
        pw, ph = parent.winfo_width(), parent.winfo_height()
        dlg.update_idletasks()
        dw, dh = dlg.winfo_width(), dlg.winfo_height()
        dlg.geometry(f"+{px+(pw-dw)//2}+{py+(ph-dh)//2}")
        dlg.wait_window()


# ═══════════════════════════════════════════════════════════════════════════════
#  GUI — MAIN APPLICATION
# ═══════════════════════════════════════════════════════════════════════════════
class FirmwareGuardApp:
    def __init__(self, root):
        self.root = root
        self.root.title("FirmwareGuard v3.0 — Advanced Firmware Security Scanner")
        self.root.geometry("1360x860")
        self.root.minsize(1100, 700)
        self.root.configure(bg=BG)

        self.font_title = Font(family=MONO, size=18, weight='bold')
        self.font_head  = Font(family=MONO, size=11, weight='bold')
        self.font_body  = Font(family=MONO, size=9)
        self.font_small = Font(family=MONO, size=8)
        self.font_badge = Font(family=MONO, size=8, weight='bold')

        self._target_path  = tk.StringVar()
        self._output_dir   = tk.StringVar(value=str(Path.home() / 'firmware_results'))
        self._scan_running = False
        self._report       = None
        self._all_detections = []
        self._log_queue    = queue.Queue()
        self._prog_queue   = queue.Queue()
        self._detail_win   = None

        self._build_ui()
        self._poll_queues()

    # ── UI CONSTRUCTION ────────────────────────────────────────────────────────

    def _build_ui(self):
        # Header
        hdr = tk.Frame(self.root, bg=BG2, height=64)
        hdr.pack(fill='x', side='top')
        hdr.pack_propagate(False)
        tk.Label(hdr, text="⬡ FirmwareGuard", font=self.font_title,
                 fg=ACCENT, bg=BG2, padx=20).pack(side='left', pady=12)
        tk.Label(hdr, text="v3.0  —  Advanced Firmware Security Scanner",
                 font=Font(family=MONO, size=9), fg=FG2, bg=BG2).pack(side='left')

        badge_frame = tk.Frame(hdr, bg=BG2)
        badge_frame.pack(side='right', padx=16)
        for txt, clr in [("YARA ✓" if YARA_OK else "YARA ✗", GREEN if YARA_OK else AMBER),
                          ("PDF ✓"  if PDF_OK  else "PDF ✗",  GREEN if PDF_OK  else AMBER)]:
            tk.Label(badge_frame, text=f" {txt} ", font=self.font_badge,
                     fg=clr, bg=BG, padx=6, pady=2, relief='flat').pack(side='left', padx=4)

        main  = tk.Frame(self.root, bg=BG)
        main.pack(fill='both', expand=True)
        left  = tk.Frame(main, bg=BG, width=340)
        left.pack(side='left', fill='y', padx=(12, 6), pady=12)
        left.pack_propagate(False)
        right = tk.Frame(main, bg=BG)
        right.pack(side='left', fill='both', expand=True, padx=(6, 12), pady=12)

        self._build_left(left)
        self._build_right(right)

        status = tk.Frame(self.root, bg=BG2, height=26)
        status.pack(fill='x', side='bottom')
        status.pack_propagate(False)
        self._status_var = tk.StringVar(value="Ready — select a firmware file or directory to begin.")
        tk.Label(status, textvariable=self._status_var, font=self.font_small,
                 fg=FG2, bg=BG2, anchor='w', padx=12).pack(fill='x')

    def _build_left(self, parent):
        def section(title):
            f = tk.Frame(parent, bg=BG2, relief='flat')
            f.pack(fill='x', pady=(0, 8))
            tk.Label(f, text=title, font=self.font_badge, fg=ACCENT, bg=BG2,
                     padx=10, pady=6).pack(anchor='w')
            tk.Frame(f, bg=BORDER, height=1).pack(fill='x', padx=8)
            body = tk.Frame(f, bg=BG2)
            body.pack(fill='x', padx=8, pady=8)
            return body

        tgt = section("TARGET")
        tk.Label(tgt, text="Firmware Image or Directory:",
                 font=self.font_small, fg=FG2, bg=BG2).pack(anchor='w')
        er = tk.Frame(tgt, bg=BG2)
        er.pack(fill='x', pady=(4, 0))
        self._path_entry = tk.Entry(er, textvariable=self._target_path,
                                    font=self.font_small, bg=BG3, fg=FG,
                                    insertbackground=ACCENT, relief='flat', bd=0)
        self._path_entry.pack(side='left', fill='x', expand=True, ipady=5, padx=(0, 4))
        self._btn(er, "Browse", self._browse_any, ACCENT2, "right")

        out_sec = section("OUTPUT")
        tk.Label(out_sec, text="Save reports to:", font=self.font_small, fg=FG2, bg=BG2).pack(anchor='w')
        outr = tk.Frame(out_sec, bg=BG2)
        outr.pack(fill='x', pady=(4, 0))
        tk.Entry(outr, textvariable=self._output_dir,
                 font=self.font_small, bg=BG3, fg=FG, insertbackground=ACCENT,
                 relief='flat', bd=0).pack(side='left', fill='x', expand=True, ipady=5, padx=(0, 4))
        self._btn(outr, "Browse", self._browse_output, ACCENT2, "right")

        act = tk.Frame(parent, bg=BG)
        act.pack(fill='x', pady=(4, 0))
        self._scan_btn = tk.Button(
            act, text="▶  SCAN FIRMWARE", font=Font(family=MONO, size=11, weight='bold'),
            fg=BG, bg=ACCENT, activebackground=FG, activeforeground=BG,
            relief='flat', bd=0, cursor='hand2', pady=12,
            command=self._start_scan)
        self._scan_btn.pack(fill='x', pady=(0, 6))

        btn_row = tk.Frame(act, bg=BG)
        btn_row.pack(fill='x')
        self._open_pdf_btn = tk.Button(btn_row, text="📄 PDF",
                                       font=self.font_small, fg=ACCENT, bg=BG3,
                                       relief='flat', bd=0, cursor='hand2', pady=6,
                                       state='disabled', command=self._open_pdf)
        self._open_pdf_btn.pack(side='left', fill='x', expand=True, padx=(0, 2))

        self._open_json_btn = tk.Button(btn_row, text="{ } JSON",
                                        font=self.font_small, fg=ACCENT, bg=BG3,
                                        relief='flat', bd=0, cursor='hand2', pady=6,
                                        state='disabled', command=self._open_json)
        self._open_json_btn.pack(side='left', fill='x', expand=True, padx=(0, 2))

        self._open_csv_btn = tk.Button(btn_row, text="📊 CSV",
                                       font=self.font_small, fg=ACCENT, bg=BG3,
                                       relief='flat', bd=0, cursor='hand2', pady=6,
                                       state='disabled', command=self._open_csv)
        self._open_csv_btn.pack(side='left', fill='x', expand=True)

        prog_sec = section("PROGRESS")
        self._prog_label = tk.Label(prog_sec, text="Idle", font=self.font_small,
                                    fg=FG2, bg=BG2, anchor='w')
        self._prog_label.pack(fill='x')
        self._progbar = ttk.Progressbar(prog_sec, mode='determinate', maximum=100)
        style = ttk.Style()
        style.theme_use('clam')
        style.configure("Horizontal.TProgressbar",
                        troughcolor=BG3, background=ACCENT,
                        bordercolor=BG3, lightcolor=ACCENT, darkcolor=ACCENT)
        self._progbar.pack(fill='x', pady=(4, 0))

        cnt_sec = section("LAST SCAN")
        cnt_grid = tk.Frame(cnt_sec, bg=BG2)
        cnt_grid.pack(fill='x')
        self._cnt_vars = {}
        for col, (key, lbl, clr) in enumerate([
            ('TOTAL',    'Files',    FG),
            ('CRITICAL', 'Critical', RED),
            ('HIGH',     'High',     ORANGE),
            ('MEDIUM',   'Medium',   AMBER),
            ('LOW',      'Low',      GREEN)]):
            f = tk.Frame(cnt_grid, bg=BG3, width=54)
            f.pack(side='left', fill='x', expand=True, padx=2)
            f.pack_propagate(False)
            self._cnt_vars[key] = tk.StringVar(value='—')
            tk.Label(f, textvariable=self._cnt_vars[key],
                     font=Font(family=MONO, size=13, weight='bold'),
                     fg=clr, bg=BG3).pack(pady=(5, 0))
            tk.Label(f, text=lbl, font=Font(family=MONO, size=7),
                     fg=FG2, bg=BG3).pack(pady=(0, 5))

        # Recon summary mini-panel
        recon_sec = section("RECON OVERVIEW")
        self._recon_vars = {}
        recon_items = [
            ('passwd',    'passwd/shadow', RED),
            ('ssl',       'SSL certs',     AMBER),
            ('ssh_keys',  'SSH keys',      RED),
            ('wifi',      'WiFi configs',  ORANGE),
            ('creds',     'Cred hits',     RED),
            ('ips',       'Hardcoded IPs', PURPLE),
        ]
        for row_i, (key, lbl, clr) in enumerate(recon_items):
            rf = tk.Frame(recon_sec, bg=BG2)
            rf.pack(fill='x', pady=1)
            tk.Label(rf, text=f"{lbl}:", font=Font(family=MONO, size=7),
                     fg=FG2, bg=BG2, width=14, anchor='w').pack(side='left')
            self._recon_vars[key] = tk.StringVar(value='—')
            tk.Label(rf, textvariable=self._recon_vars[key],
                     font=Font(family=MONO, size=7, weight='bold'),
                     fg=clr, bg=BG2, anchor='w').pack(side='left')

    def _build_right(self, parent):
        nb = ttk.Notebook(parent)
        nb.pack(fill='both', expand=True)
        style = ttk.Style()
        style.configure('TNotebook', background=BG2, borderwidth=0)
        style.configure('TNotebook.Tab', background=BG3, foreground=FG2,
                        padding=[12, 6], font=(MONO, 9))
        style.map('TNotebook.Tab',
                  background=[('selected', BG2)],
                  foreground=[('selected', ACCENT)])

        # ── Tab 1: Binary Detections ───────────────────────────────────────────
        res_frame = tk.Frame(nb, bg=BG2)
        nb.add(res_frame, text="  🔍 Detections  ")
        tb = tk.Frame(res_frame, bg=BG2)
        tb.pack(fill='x', padx=8, pady=(8, 4))
        tk.Label(tb, text="Filter:", font=self.font_small, fg=FG2, bg=BG2).pack(side='left')
        self._filter_var = tk.StringVar()
        self._filter_var.trace_add('write', lambda *a: self._apply_filter())
        tk.Entry(tb, textvariable=self._filter_var, font=self.font_small,
                 bg=BG3, fg=FG, insertbackground=ACCENT, relief='flat', bd=0,
                 width=20).pack(side='left', ipady=4, padx=6)
        self._sev_filter = tk.StringVar(value='ALL')
        for sev in ('ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'):
            clr = SEV_COLOR.get(sev, FG2)
            tk.Radiobutton(tb, text=sev, variable=self._sev_filter, value=sev,
                           font=self.font_badge, fg=clr, bg=BG2,
                           selectcolor=BG3, activebackground=BG2,
                           command=self._apply_filter).pack(side='left', padx=3)
        tk.Button(tb, text="↕ Score", font=self.font_small, fg=FG2, bg=BG3,
                  activebackground=BG2, relief='flat', bd=0, padx=8, pady=3,
                  cursor='hand2', command=self._sort_results).pack(side='right')

        cols = ('Severity', 'Score', 'File', 'Type', 'Arch', 'YARA', 'Decoded', 'SHA-256')
        tree_frame = tk.Frame(res_frame, bg=BG2)
        tree_frame.pack(fill='both', expand=True, padx=8, pady=(0, 8))
        style.configure('Treeview', background=BG3, foreground=FG,
                        fieldbackground=BG3, borderwidth=0, rowheight=24, font=(MONO, 8))
        style.configure('Treeview.Heading', background=BG2, foreground=ACCENT,
                        relief='flat', font=(MONO, 8, 'bold'))
        style.map('Treeview', background=[('selected', '#1e3a5a')],
                  foreground=[('selected', FG)])
        self._tree = ttk.Treeview(tree_frame, columns=cols, show='headings', selectmode='browse')
        col_w = {'Severity': 75, 'Score': 55, 'File': 220, 'Type': 65,
                 'Arch': 55, 'YARA': 50, 'Decoded': 65, 'SHA-256': 130}
        for col in cols:
            self._tree.heading(col, text=col, command=lambda c=col: self._sort_by(c))
            self._tree.column(col, width=col_w.get(col, 100),
                              anchor='center' if col not in ('File', 'SHA-256') else 'w',
                              stretch=(col == 'File'))
        vsb = ttk.Scrollbar(tree_frame, orient='vertical', command=self._tree.yview)
        hsb = ttk.Scrollbar(tree_frame, orient='horizontal', command=self._tree.xview)
        self._tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        vsb.pack(side='right', fill='y')
        hsb.pack(side='bottom', fill='x')
        self._tree.pack(fill='both', expand=True)
        self._tree.bind('<Double-1>', self._on_tree_dclick)
        self._tree.bind('<Return>', self._on_tree_dclick)
        for sev in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW'):
            self._tree.tag_configure(sev, foreground=SEV_COLOR[sev])

        # ── Tab 2: Sensitive Files ─────────────────────────────────────────────
        sf_frame = tk.Frame(nb, bg=BG)
        nb.add(sf_frame, text="  🗝 Sensitive Files  ")
        self._build_sensitive_tab(sf_frame)

        # ── Tab 3: Credentials ─────────────────────────────────────────────────
        cr_frame = tk.Frame(nb, bg=BG)
        nb.add(cr_frame, text="  🔑 Credentials  ")
        self._build_creds_tab(cr_frame)

        # ── Tab 4: Network ─────────────────────────────────────────────────────
        net_frame = tk.Frame(nb, bg=BG)
        nb.add(net_frame, text="  🌐 Network  ")
        self._build_network_tab(net_frame)

        # ── Tab 5: Summary Dashboard ───────────────────────────────────────────
        sum_frame = tk.Frame(nb, bg=BG)
        nb.add(sum_frame, text="  📊 Summary  ")
        self._build_summary_tab(sum_frame)

        # ── Tab 6: Live Log ────────────────────────────────────────────────────
        log_frame = tk.Frame(nb, bg=BG)
        nb.add(log_frame, text="  📋 Live Log  ")
        log_tb = tk.Frame(log_frame, bg=BG)
        log_tb.pack(fill='x', padx=8, pady=(8, 4))
        tk.Button(log_tb, text="Clear", font=self.font_small, fg=FG2, bg=BG3,
                  activebackground=BG2, relief='flat', bd=0, padx=8, pady=3,
                  cursor='hand2',
                  command=lambda: self._log.delete('1.0', 'end')).pack(side='right')
        self._log = tk.Text(log_frame, bg=BG, fg=FG2, font=Font(family=MONO, size=8),
                            insertbackground=ACCENT, relief='flat', bd=0,
                            wrap='none', state='disabled')
        lvsb = ttk.Scrollbar(log_frame, orient='vertical', command=self._log.yview)
        lhsb = ttk.Scrollbar(log_frame, orient='horizontal', command=self._log.xview)
        self._log.configure(yscrollcommand=lvsb.set, xscrollcommand=lhsb.set)
        lvsb.pack(side='right', fill='y')
        lhsb.pack(side='bottom', fill='x')
        self._log.pack(fill='both', expand=True, padx=8, pady=(0, 8))
        self._log.tag_configure('threat', foreground=ORANGE)
        self._log.tag_configure('crit',   foreground=RED)
        self._log.tag_configure('ok',     foreground=GREEN)
        self._log.tag_configure('info',   foreground=ACCENT)
        self._log.tag_configure('muted',  foreground=MUTED)

        self._nb = nb

    def _build_sensitive_tab(self, parent):
        tb = tk.Frame(parent, bg=BG)
        tb.pack(fill='x', padx=8, pady=(8, 4))
        tk.Label(tb, text="Sensitive files found in firmware filesystem:",
                 font=self.font_small, fg=FG2, bg=BG).pack(side='left')

        cols = ('Severity', 'Category', 'File', 'Description', 'Size', 'SHA-256')
        frame = tk.Frame(parent, bg=BG)
        frame.pack(fill='both', expand=True, padx=8, pady=(0, 8))
        self._sf_tree = ttk.Treeview(frame, columns=cols, show='headings', selectmode='browse')
        col_w = {'Severity': 75, 'Category': 80, 'File': 200, 'Description': 240,
                 'Size': 70, 'SHA-256': 140}
        for col in cols:
            self._sf_tree.heading(col, text=col)
            self._sf_tree.column(col, width=col_w.get(col, 100),
                                  anchor='center' if col in ('Severity', 'Category', 'Size') else 'w',
                                  stretch=(col == 'Description'))
        vsb = ttk.Scrollbar(frame, orient='vertical', command=self._sf_tree.yview)
        hsb = ttk.Scrollbar(frame, orient='horizontal', command=self._sf_tree.xview)
        self._sf_tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        vsb.pack(side='right', fill='y')
        hsb.pack(side='bottom', fill='x')
        self._sf_tree.pack(fill='both', expand=True)
        self._sf_tree.bind('<Double-1>', self._on_sf_dclick)
        for sev in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW'):
            self._sf_tree.tag_configure(sev, foreground=SEV_COLOR[sev])

    def _build_creds_tab(self, parent):
        tb = tk.Frame(parent, bg=BG)
        tb.pack(fill='x', padx=8, pady=(8, 4))
        tk.Label(tb, text="Hardcoded credentials found in config/script files:",
                 font=self.font_small, fg=FG2, bg=BG).pack(side='left')

        cols = ('Severity', 'Type', 'File', 'Line', 'Context')
        frame = tk.Frame(parent, bg=BG)
        frame.pack(fill='both', expand=True, padx=8, pady=(0, 8))
        self._cr_tree = ttk.Treeview(frame, columns=cols, show='headings', selectmode='browse')
        col_w = {'Severity': 75, 'Type': 120, 'File': 160, 'Line': 50, 'Context': 400}
        for col in cols:
            self._cr_tree.heading(col, text=col)
            self._cr_tree.column(col, width=col_w.get(col, 100),
                                  anchor='center' if col in ('Severity', 'Line') else 'w',
                                  stretch=(col == 'Context'))
        vsb = ttk.Scrollbar(frame, orient='vertical', command=self._cr_tree.yview)
        hsb = ttk.Scrollbar(frame, orient='horizontal', command=self._cr_tree.xview)
        self._cr_tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        vsb.pack(side='right', fill='y')
        hsb.pack(side='bottom', fill='x')
        self._cr_tree.pack(fill='both', expand=True)
        for sev in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW'):
            self._cr_tree.tag_configure(sev, foreground=SEV_COLOR[sev])

    def _build_network_tab(self, parent):
        # Two panes: left=protocols/services, right=IPs
        pf = tk.Frame(parent, bg=BG)
        pf.pack(fill='both', expand=True, padx=8, pady=8)

        # Left: protocols
        lf = tk.Frame(pf, bg=BG)
        lf.pack(side='left', fill='both', expand=True, padx=(0, 4))
        tk.Label(lf, text="⚠  Insecure Protocols & Services",
                 font=self.font_badge, fg=ORANGE, bg=BG).pack(anchor='w', pady=(0, 4))
        cols = ('Severity', 'Protocol/Service', 'File')
        frame_l = tk.Frame(lf, bg=BG)
        frame_l.pack(fill='both', expand=True)
        self._proto_tree = ttk.Treeview(frame_l, columns=cols, show='headings', selectmode='browse')
        col_w = {'Severity': 75, 'Protocol/Service': 130, 'File': 220}
        for col in cols:
            self._proto_tree.heading(col, text=col)
            self._proto_tree.column(col, width=col_w.get(col, 100),
                                    anchor='center' if col == 'Severity' else 'w',
                                    stretch=(col == 'File'))
        vsb1 = ttk.Scrollbar(frame_l, orient='vertical', command=self._proto_tree.yview)
        vsb1.pack(side='right', fill='y')
        self._proto_tree.configure(yscrollcommand=vsb1.set)
        self._proto_tree.pack(fill='both', expand=True)
        for sev in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW'):
            self._proto_tree.tag_configure(sev, foreground=SEV_COLOR[sev])

        # Right: IPs
        rf = tk.Frame(pf, bg=BG, width=280)
        rf.pack(side='left', fill='both', padx=(4, 0))
        rf.pack_propagate(False)
        tk.Label(rf, text="📡  Hardcoded IP Addresses",
                 font=self.font_badge, fg=PURPLE, bg=BG).pack(anchor='w', pady=(0, 4))
        self._ip_text = tk.Text(rf, bg=BG3, fg=PURPLE, font=Font(family=MONO, size=8),
                                 relief='flat', bd=0, wrap='none', state='disabled')
        ip_vsb = ttk.Scrollbar(rf, orient='vertical', command=self._ip_text.yview)
        self._ip_text.configure(yscrollcommand=ip_vsb.set)
        ip_vsb.pack(side='right', fill='y')
        self._ip_text.pack(fill='both', expand=True)

    def _build_summary_tab(self, parent):
        """Comprehensive scan summary dashboard — firmwalker-style but better."""
        # Scrollable canvas
        canvas = tk.Canvas(parent, bg=BG, highlightthickness=0)
        vsb    = ttk.Scrollbar(parent, orient='vertical', command=canvas.yview)
        canvas.configure(yscrollcommand=vsb.set)
        vsb.pack(side='right', fill='y')
        canvas.pack(fill='both', expand=True)
        self._sum_body = tk.Frame(canvas, bg=BG)
        cw = canvas.create_window((0, 0), window=self._sum_body, anchor='nw')
        self._sum_body.bind('<Configure>',
                            lambda e: canvas.configure(scrollregion=canvas.bbox('all')))
        canvas.bind('<Configure>', lambda e: canvas.itemconfig(cw, width=e.width))

        # Placeholder
        self._sum_placeholder = tk.Label(
            self._sum_body,
            text="Run a scan to see the full security summary here.",
            font=Font(family=MONO, size=11), fg=MUTED, bg=BG, pady=40)
        self._sum_placeholder.pack()

    # ── HELPERS ────────────────────────────────────────────────────────────────
    def _btn(self, parent, text, cmd, bg, side='left'):
        b = tk.Button(parent, text=text, font=self.font_small,
                      fg=FG, bg=bg, activebackground=BG2, activeforeground=FG,
                      relief='flat', bd=0, cursor='hand2', padx=8, pady=4,
                      command=cmd)
        b.pack(side=side, padx=2)
        return b

    def _log_msg(self, msg):      self._log_queue.put(msg)
    def _prog_update(self, d, t): self._prog_queue.put((d, t))

    def _poll_queues(self):
        try:
            while True:
                msg = self._log_queue.get_nowait()
                self._write_log(msg)
        except queue.Empty: pass
        try:
            while True:
                done, total = self._prog_queue.get_nowait()
                pct = int(done * 100 / total) if total else 0
                self._progbar['value'] = pct
                self._prog_label.config(text=f"  {done} / {total}  ({pct}%)")
        except queue.Empty: pass
        self.root.after(60, self._poll_queues)

    def _write_log(self, msg):
        self._log.configure(state='normal')
        ts   = datetime.now().strftime('%H:%M:%S')
        line = f"[{ts}]  {msg}\n"
        if   'CRITICAL' in msg:                           tag = 'crit'
        elif any(x in msg for x in ('[!]','HIGH','[✓]')): tag = 'threat'
        elif any(x in msg for x in ('[+]','[*]')):        tag = 'info'
        elif '[-]' in msg:                                 tag = 'threat'
        else:                                              tag = 'muted'
        self._log.insert('end', line, tag)
        self._log.see('end')
        self._log.configure(state='disabled')

    def _browse_any(self):
        choice = BrowseDialog(self.root).result
        if choice == 'file':
            path = filedialog.askopenfilename(
                title="Select Firmware Image",
                filetypes=[("Firmware Images", "*.bin *.img *.fw *.trx *.chk *.rom *.squashfs"),
                           ("All Files", "*.*")])
        else:
            path = filedialog.askdirectory(title="Select Extracted Firmware Directory")
        if path: self._target_path.set(path)

    def _browse_output(self):
        path = filedialog.askdirectory(title="Select Output Directory")
        if path: self._output_dir.set(path)

    # ── SCAN ───────────────────────────────────────────────────────────────────
    def _start_scan(self):
        if self._scan_running: return
        target = self._target_path.get().strip()
        if not target:
            messagebox.showwarning("No Target", "Please select a firmware file or directory first.")
            return
        if not Path(target).exists():
            messagebox.showerror("Not Found", f"Path does not exist:\n{target}")
            return

        self._scan_btn.config(state='disabled', text="⏳  Scanning …", bg=MUTED)
        for b in (self._open_pdf_btn, self._open_json_btn, self._open_csv_btn):
            b.config(state='disabled')
        for key in self._cnt_vars:  self._cnt_vars[key].set('…')
        for key in self._recon_vars: self._recon_vars[key].set('…')
        self._tree.delete(*self._tree.get_children())
        self._sf_tree.delete(*self._sf_tree.get_children())
        self._cr_tree.delete(*self._cr_tree.get_children())
        self._proto_tree.delete(*self._proto_tree.get_children())
        self._ip_text.configure(state='normal')
        self._ip_text.delete('1.0', 'end')
        self._ip_text.configure(state='disabled')
        self._progbar['value'] = 0
        self._report       = None
        self._scan_running = True
        self._nb.select(5)  # Live Log
        threading.Thread(target=self._scan_worker, args=(target,), daemon=True).start()

    def _scan_worker(self, target):
        try:
            t0  = time.time()
            out = self._output_dir.get() or 'results'
            scanner = SmartFirmwareScanner(
                output_dir=out, log_cb=self._log_msg, prog_cb=self._prog_update)
            self._log_msg(f"[*] Target: {target}")
            p = Path(target)
            report = scanner.scan_directory(target) if p.is_dir() else scanner.scan_firmware(target)
            elapsed = time.time() - t0
            if 'error' in report:
                self._log_msg(f"[-] Error: {report['error']}")
            self._report = report
            self.root.after(0, self._scan_done, report, elapsed)
        except Exception as ex:
            self._log_msg(f"[-] Fatal scan error: {ex}")
            self.root.after(0, self._scan_done, {'error': str(ex)}, 0)

    def _scan_done(self, report, elapsed):
        self._scan_running = False
        self._scan_btn.config(state='normal', text="▶  SCAN FIRMWARE", bg=ACCENT)
        self._progbar['value'] = 100

        if 'error' in report:
            self._prog_label.config(text=f"Error: {report['error']}")
            self._status_var.set(f"Scan failed: {report['error']}")
            return

        s  = report['summary']
        rs = report.get('recon_summary', {})
        self._prog_label.config(text=f"  Done — {elapsed:.1f}s")
        self._status_var.set(
            f"Scan complete in {elapsed:.1f}s  |  {s['total_files']} files  |  "
            f"{s['threats']} binary threats  |  "
            f"{len(report.get('sensitive_files',[]))} sensitive files  |  "
            f"{len(report.get('credentials',[]))} cred hits")

        # Binary counters
        self._cnt_vars['TOTAL'].set(str(s['total_files']))
        for sev in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW'):
            self._cnt_vars[sev].set(str(s[sev]))

        # Recon counters
        passwd_count = rs.get('passwd_files', 0)
        self._recon_vars['passwd'].set(str(passwd_count))
        self._recon_vars['ssl'].set(str(rs.get('ssl_certs', 0)))
        self._recon_vars['ssh_keys'].set(str(rs.get('ssh_keys', 0)))
        self._recon_vars['wifi'].set(str(rs.get('wifi_configs', 0)))
        self._recon_vars['creds'].set(str(rs.get('credential_hits', 0)))
        self._recon_vars['ips'].set(str(rs.get('hardcoded_ips', 0)))

        # Populate trees
        self._all_detections = report.get('detections', [])
        self._apply_filter()
        self._populate_sensitive_tree(report.get('sensitive_files', []))
        self._populate_creds_tree(report.get('credentials', []))
        self._populate_network(report.get('network', {}))
        self._build_summary_display(report)

        # Enable buttons
        for b, key in [(self._open_pdf_btn, '_pdf_path'),
                       (self._open_json_btn, '_json_path'),
                       (self._open_csv_btn,  '_csv_path')]:
            if report.get(key): b.config(state='normal')

        self._nb.select(4)  # Summary tab

        if s['threats'] == 0 and len(report.get('sensitive_files', [])) == 0:
            self._scan_btn.config(bg=GREEN, text="✓  Clean")
        else:
            self._scan_btn.config(
                bg=RED if s['CRITICAL'] else ORANGE,
                text=f"⚠  {s['threats']} Threats | {len(report.get('sensitive_files',[]))} Sensitive Files")
        self.root.after(4000, lambda: self._scan_btn.config(bg=ACCENT, text="▶  SCAN FIRMWARE"))

    # ── RESULTS POPULATION ─────────────────────────────────────────────────────

    def _populate_tree(self, detections):
        self._tree.delete(*self._tree.get_children())
        for d in detections:
            sev   = d['severity']
            yara_n = len(d.get('yara_matches', []))
            dec_n  = len(d.get('decoded_threats', []))
            self._tree.insert('', 'end', iid=d['file'], tags=(sev,), values=(
                sev, f"{d['threat_score']:.1f}", d['file_name'],
                d['file_type'], d['architecture'],
                str(yara_n), str(dec_n), d['sha256'][:20] + '…'))

    def _populate_sensitive_tree(self, items):
        self._sf_tree.delete(*self._sf_tree.get_children())
        for sf in sorted(items, key=lambda x: ('CRITICAL','HIGH','MEDIUM','LOW').index(x['severity'])):
            self._sf_tree.insert('', 'end', iid=sf['file'], tags=(sf['severity'],), values=(
                sf['severity'], sf['category'], sf['file_name'],
                sf['description'], f"{sf['size']:,}", sf['sha256'][:20] + '…'))

    def _populate_creds_tree(self, items):
        self._cr_tree.delete(*self._cr_tree.get_children())
        for i, cr in enumerate(sorted(items,
                key=lambda x: ('CRITICAL','HIGH','MEDIUM','LOW').index(x['severity']))):
            self._cr_tree.insert('', 'end', iid=f"cr_{i}", tags=(cr['severity'],), values=(
                cr['severity'], cr['label'], cr['file_name'], str(cr['line']),
                cr['context'][:100]))

    def _populate_network(self, net):
        self._proto_tree.delete(*self._proto_tree.get_children())
        protocols = net.get('protocols', [])
        services  = net.get('services', [])
        for i, p in enumerate(protocols):
            self._proto_tree.insert('', 'end', iid=f"proto_{i}", tags=(p['severity'],),
                                    values=(p['severity'], p['protocol'], p['file_name']))
        for i, s in enumerate(services):
            self._proto_tree.insert('', 'end', iid=f"svc_{i}", tags=(s['severity'],),
                                    values=(s['severity'], f"[svc] {s['service']}", s['file_name']))

        self._ip_text.configure(state='normal')
        self._ip_text.delete('1.0', 'end')
        ips = net.get('ips', {})
        if ips:
            for ip, files in sorted(ips.items()):
                self._ip_text.insert('end', f"  {ip}\n")
                for f in files[:2]:
                    self._ip_text.insert('end', f"    └ {Path(f).name}\n")
        else:
            self._ip_text.insert('end', '  No external IPs found.\n')
        self._ip_text.configure(state='disabled')

    def _build_summary_display(self, report):
        """Rebuild the Summary tab with a full security overview dashboard."""
        for w in self._sum_body.winfo_children():
            w.destroy()

        s  = report['summary']
        rs = report.get('recon_summary', {})
        net = report.get('network', {})

        def card(parent, title, color=ACCENT):
            outer = tk.Frame(parent, bg=BG2, relief='flat')
            outer.pack(fill='x', padx=16, pady=5)
            hdr = tk.Frame(outer, bg=color)
            hdr.pack(fill='x')
            tk.Label(hdr, text=f"  {title}", font=Font(family=MONO, size=9, weight='bold'),
                     fg=BG, bg=color, pady=4, padx=4).pack(side='left')
            body = tk.Frame(outer, bg=BG2)
            body.pack(fill='x', padx=12, pady=8)
            return body

        def stat_row(parent, label, value, vcolor=FG):
            f = tk.Frame(parent, bg=BG2)
            f.pack(fill='x', pady=1)
            tk.Label(f, text=f"  {label}", font=Font(family=MONO, size=8),
                     fg=FG2, bg=BG2, width=30, anchor='w').pack(side='left')
            tk.Label(f, text=str(value), font=Font(family=MONO, size=8, weight='bold'),
                     fg=vcolor, bg=BG2, anchor='w').pack(side='left')

        # Title
        tk.Label(self._sum_body,
                 text="⬡ FirmwareGuard  —  Security Scan Summary",
                 font=Font(family=MONO, size=14, weight='bold'),
                 fg=ACCENT, bg=BG, pady=12).pack(anchor='w', padx=16)

        # ── Binary Threat Overview ─────────────────────────────────────────────
        b = card(self._sum_body, "▶  BINARY THREAT OVERVIEW", ACCENT)
        stat_row(b, "Total files scanned",       s['total_files'],   FG)
        stat_row(b, "Binary threats detected",   s['threats'],       RED if s['threats'] else GREEN)
        stat_row(b, "  ├ CRITICAL",              s['CRITICAL'],      RED)
        stat_row(b, "  ├ HIGH",                  s['HIGH'],          ORANGE)
        stat_row(b, "  ├ MEDIUM",                s['MEDIUM'],        AMBER)
        stat_row(b, "  └ LOW",                   s['LOW'],           GREEN)
        stat_row(b, "False positives suppressed",s['fp_suppressed'], FG2)

        # ── Sensitive Files ────────────────────────────────────────────────────
        sf_all  = report.get('sensitive_files', [])
        by_cat  = defaultdict(list)
        for sf in sf_all: by_cat[sf['category']].append(sf)
        b2 = card(self._sum_body, "🗝  SENSITIVE FILES", RED)
        stat_row(b2, "Total sensitive files",     len(sf_all),                   RED if sf_all else GREEN)
        stat_row(b2, "  passwd / shadow files",   len(by_cat.get('auth', [])),   RED)
        stat_row(b2, "  SSH private keys",         len(by_cat.get('ssh_key', [])),RED)
        stat_row(b2, "  SSL certs / keys",         len(by_cat.get('ssl', [])),    AMBER)
        stat_row(b2, "  WiFi PSK / configs",       len(by_cat.get('wifi', [])),   ORANGE)
        stat_row(b2, "  VPN configs",              len(by_cat.get('vpn', [])),    ORANGE)
        stat_row(b2, "  Config files",             len(by_cat.get('config', [])), FG2)
        stat_row(b2, "  Databases (.sqlite/.db)",  len(by_cat.get('db', [])),     AMBER)
        stat_row(b2, "  Other",                    len(sf_all) - sum(len(v) for v in by_cat.values() if any(k in by_cat for k in by_cat)), FG2)
        if sf_all:
            # Show top 5
            tk.Label(b2, text="  Recent findings:", font=Font(family=MONO, size=7),
                     fg=FG2, bg=BG2).pack(anchor='w', pady=(4, 0))
            for sf in sf_all[:5]:
                clr = SEV_COLOR.get(sf['severity'], FG)
                tk.Label(b2, text=f"    [{sf['severity']:8s}] {sf['file_name']:30s} — {sf['description']}",
                         font=Font(family=MONO, size=7), fg=clr, bg=BG2).pack(anchor='w')

        # ── Credentials ────────────────────────────────────────────────────────
        creds = report.get('credentials', [])
        ctype_counts = defaultdict(int)
        for c in creds: ctype_counts[c['label']] += 1
        b3 = card(self._sum_body, "🔑  HARDCODED CREDENTIALS", ORANGE)
        stat_row(b3, "Total credential hits",     len(creds),                              RED if creds else GREEN)
        stat_row(b3, "  CRITICAL hits",           rs.get('crit_cred_hits', 0),             RED)
        stat_row(b3, "  HIGH hits",               rs.get('high_cred_hits', 0),             ORANGE)
        for lbl, cnt in sorted(ctype_counts.items(), key=lambda x: -x[1])[:6]:
            stat_row(b3, f"  {lbl}", cnt, AMBER)
        if creds:
            tk.Label(b3, text="  Recent hits:", font=Font(family=MONO, size=7),
                     fg=FG2, bg=BG2).pack(anchor='w', pady=(4, 0))
            for cr in creds[:4]:
                clr = SEV_COLOR.get(cr['severity'], FG)
                ctx = cr['context'][:70]
                tk.Label(b3, text=f"    [{cr['severity']:8s}] {cr['file_name']}:{cr['line']}  {ctx}",
                         font=Font(family=MONO, size=7), fg=clr, bg=BG2).pack(anchor='w')

        # ── Network Exposure ───────────────────────────────────────────────────
        protos = net.get('protocols', [])
        svcs   = net.get('services', [])
        ips    = net.get('ips', {})
        proto_cnt = defaultdict(int)
        for p in protos: proto_cnt[p['protocol']] += 1
        svc_set = list({s['service'] for s in svcs})
        b4 = card(self._sum_body, "🌐  NETWORK EXPOSURE", PURPLE)
        stat_row(b4, "Hardcoded IPs (external)",  len(ips),    PURPLE if ips else GREEN)
        stat_row(b4, "Insecure protocol refs",     len(protos), RED if protos else GREEN)
        for proto, cnt in sorted(proto_cnt.items(), key=lambda x: -x[1]):
            sev_clr = RED if proto in ('telnetd','rsh/rlogin') else ORANGE
            stat_row(b4, f"  {proto}", cnt, sev_clr)
        stat_row(b4, "Network services detected",  len(svc_set), ACCENT)
        if svc_set:
            stat_row(b4, "  Services", ', '.join(svc_set), FG2)
        if ips:
            tk.Label(b4, text="  Hardcoded IPs (first 8):",
                     font=Font(family=MONO, size=7), fg=FG2, bg=BG2).pack(anchor='w', pady=(4, 0))
            for ip in list(ips.keys())[:8]:
                tk.Label(b4, text=f"    {ip}",
                         font=Font(family=MONO, size=7), fg=PURPLE, bg=BG2).pack(anchor='w')

        # ── YARA breakdown ─────────────────────────────────────────────────────
        yara_rules_hit = defaultdict(int)
        for d in report.get('detections', []):
            for ym in d.get('yara_matches', []):
                yara_rules_hit[ym['rule']] += 1
        b5 = card(self._sum_body, "🛡  YARA RULE HITS", AMBER)
        if yara_rules_hit:
            for rule, cnt in sorted(yara_rules_hit.items(), key=lambda x: -x[1]):
                stat_row(b5, f"  {rule}", cnt, AMBER)
        else:
            stat_row(b5, "  No YARA matches", '' if not YARA_OK else '0', FG2)
        if not YARA_OK:
            stat_row(b5, "  ⚠ YARA not installed", "pip install yara-python", ORANGE)

        # Footer
        tk.Label(self._sum_body,
                 text=f"  Generated: {report['meta']['generated']}  |  "
                      f"FirmwareGuard v3.0",
                 font=Font(family=MONO, size=7), fg=MUTED, bg=BG, pady=8).pack(anchor='w', padx=16)

    # ── FILTER / SORT ──────────────────────────────────────────────────────────
    def _apply_filter(self, *args):
        if not hasattr(self, '_all_detections'): return
        txt = self._filter_var.get().lower()
        sev = self._sev_filter.get()
        filtered = [d for d in self._all_detections
                    if (sev == 'ALL' or d['severity'] == sev) and
                       (not txt or txt in d['file_name'].lower() or
                        txt in d['file_type'].lower())]
        self._populate_tree(filtered)

    _sort_asc = True
    def _sort_results(self):
        self._sort_asc = not self._sort_asc
        items = [(self._tree.set(i, 'Score'), i) for i in self._tree.get_children()]
        items.sort(key=lambda x: float(x[0]), reverse=not self._sort_asc)
        for idx, (_, iid) in enumerate(items):
            self._tree.move(iid, '', idx)

    def _sort_by(self, col):
        items = [(self._tree.set(i, col), i) for i in self._tree.get_children()]
        try:    items.sort(key=lambda x: float(x[0]))
        except: items.sort(key=lambda x: x[0].lower())
        for idx, (_, iid) in enumerate(items):
            self._tree.move(iid, '', idx)

    def _on_tree_dclick(self, event=None):
        sel = self._tree.selection()
        if not sel: return
        iid = sel[0]
        if not self._all_detections: return
        det = next((d for d in self._all_detections if d['file'] == iid), None)
        if det: self._show_detail(det)

    def _on_sf_dclick(self, event=None):
        sel = self._sf_tree.selection()
        if not sel or not self._report: return
        iid = sel[0]
        sf  = next((s for s in self._report.get('sensitive_files', [])
                    if s['file'] == iid), None)
        if sf: self._show_sf_detail(sf)

    # ── DETAIL WINDOWS ─────────────────────────────────────────────────────────
    def _show_detail(self, det):
        if self._detail_win and self._detail_win.winfo_exists():
            self._detail_win.destroy()
        win = tk.Toplevel(self.root)
        win.title(f"Detail — {det['file_name']}")
        win.geometry("860x680")
        win.configure(bg=BG)
        self._detail_win = win

        sev  = det['severity']
        sclr = SEV_COLOR[sev]
        hdr  = tk.Frame(win, bg=SEV_BG.get(sev, BG2))
        hdr.pack(fill='x')
        tk.Label(hdr, text=f"  [{sev}]  {det['file_name']}",
                 font=Font(family=MONO, size=13, weight='bold'),
                 fg=sclr, bg=SEV_BG.get(sev, BG2), pady=10, padx=10).pack(side='left')
        tk.Label(hdr, text=f"Score: {det['threat_score']}",
                 font=Font(family=MONO, size=12, weight='bold'),
                 fg=sclr, bg=SEV_BG.get(sev, BG2), pady=10, padx=16).pack(side='right')

        canvas = tk.Canvas(win, bg=BG, highlightthickness=0)
        vsb    = ttk.Scrollbar(win, orient='vertical', command=canvas.yview)
        canvas.configure(yscrollcommand=vsb.set)
        vsb.pack(side='right', fill='y')
        canvas.pack(fill='both', expand=True)
        body = tk.Frame(canvas, bg=BG)
        cw   = canvas.create_window((0, 0), window=body, anchor='nw')
        body.bind('<Configure>', lambda e: canvas.configure(scrollregion=canvas.bbox('all')))
        canvas.bind('<Configure>', lambda e: canvas.itemconfig(cw, width=e.width))

        def row(parent, k, v, mono=False):
            f = tk.Frame(parent, bg=BG2)
            f.pack(fill='x', padx=12, pady=1)
            tk.Label(f, text=f"{k}:", font=Font(family=MONO, size=8, weight='bold'),
                     fg=FG2, bg=BG2, width=16, anchor='w').pack(side='left')
            tk.Label(f, text=str(v), font=Font(family=MONO, size=8),
                     fg=FG, bg=BG2, anchor='w', wraplength=580, justify='left').pack(side='left', fill='x')

        def sec(txt):
            f = tk.Frame(body, bg=BG)
            f.pack(fill='x', padx=12, pady=(10, 2))
            tk.Label(f, text=f"── {txt}", font=Font(family=MONO, size=9, weight='bold'),
                     fg=ACCENT, bg=BG).pack(side='left')

        sec("File Info")
        row(body, "Path",        det['file'])
        row(body, "Type / Arch", f"{det['file_type']} / {det['architecture']}")
        row(body, "Size",        f"{det['size_bytes']:,} bytes")
        row(body, "Entropy",     det['entropy'])
        row(body, "Permissions", f"{det['permissions']['mode']}  flags: "
                                 f"{', '.join(det['permissions']['flags']) or 'none'}")
        row(body, "SHA-256",     det['sha256'])
        row(body, "Scanned",     det['timestamp'])

        if det['yara_matches']:
            sec(f"YARA Matches ({len(det['yara_matches'])})")
            for ym in det['yara_matches']:
                f = tk.Frame(body, bg=BG3)
                f.pack(fill='x', padx=12, pady=2)
                tk.Label(f, text=f"  {ym['rule']}",
                         font=Font(family=MONO, size=9, weight='bold'),
                         fg=SEV_COLOR.get(ym['sev'].upper(), AMBER), bg=BG3, pady=4).pack(anchor='w')
                tk.Label(f, text=f"  [{ym['sev']}]  {ym['desc']}",
                         font=Font(family=MONO, size=8), fg=FG2, bg=BG3).pack(anchor='w')
                for st in ym['strings'][:4]:
                    tk.Label(f, text=f"    @{st['off']:>8}  {st['val'][:80]}",
                             font=Font(family=MONO, size=7), fg=MUTED, bg=BG3, anchor='w').pack(anchor='w')

        if det['string_hits']:
            sec(f"Heuristic Hits ({len(det['string_hits'])})")
            for sh in det['string_hits'][:10]:
                wclr = {1: AMBER, 2: ORANGE, 3: RED}.get(sh['weight'], FG)
                f = tk.Frame(body, bg=BG2)
                f.pack(fill='x', padx=12, pady=1)
                tk.Label(f, text=f"  w={sh['weight']}  [{sh['label']}]",
                         font=Font(family=MONO, size=8, weight='bold'),
                         fg=wclr, bg=BG2, width=28, anchor='w').pack(side='left')
                tk.Label(f, text=f"@{sh['offset']}  {sh['snippet'][:80]}",
                         font=Font(family=MONO, size=7), fg=FG2, bg=BG2, anchor='w').pack(side='left', fill='x')

        if det['decoded_threats']:
            sec(f"Decoded-Layer Threats ({len(det['decoded_threats'])})")
            for dt2 in det['decoded_threats']:
                f = tk.Frame(body, bg=BG3)
                f.pack(fill='x', padx=12, pady=2)
                tk.Label(f, text=f"  Method: {dt2['method']}   "
                                 f"YARA: {len(dt2['yara'])}   Strings: {len(dt2['strings'])}",
                         font=Font(family=MONO, size=8, weight='bold'),
                         fg=ORANGE, bg=BG3, pady=4).pack(anchor='w')

        br = tk.Frame(body, bg=BG)
        br.pack(fill='x', padx=12, pady=12)
        tk.Button(br, text="Copy SHA-256", font=Font(family=MONO, size=8),
                  fg=ACCENT, bg=BG3, relief='flat', bd=0, padx=10, pady=4, cursor='hand2',
                  command=lambda: (win.clipboard_clear(),
                                   win.clipboard_append(det['sha256']))).pack(side='left', padx=4)
        tk.Button(br, text="Close", font=Font(family=MONO, size=8),
                  fg=FG2, bg=BG3, relief='flat', bd=0, padx=10, pady=4,
                  cursor='hand2', command=win.destroy).pack(side='left')

    def _show_sf_detail(self, sf):
        win = tk.Toplevel(self.root)
        win.title(f"Sensitive File — {sf['file_name']}")
        win.geometry("700x500")
        win.configure(bg=BG)

        sev  = sf['severity']
        sclr = SEV_COLOR[sev]
        hdr  = tk.Frame(win, bg=SEV_BG.get(sev, BG2))
        hdr.pack(fill='x')
        tk.Label(hdr, text=f"  [{sev}]  {sf['file_name']}  —  {sf['description']}",
                 font=Font(family=MONO, size=11, weight='bold'),
                 fg=sclr, bg=SEV_BG.get(sev, BG2), pady=8, padx=10).pack(side='left')

        info = tk.Frame(win, bg=BG2)
        info.pack(fill='x', padx=12, pady=6)
        for k, v in [("Path", sf['file']), ("Category", sf['category']),
                     ("Size", f"{sf['size']:,} bytes"), ("SHA-256", sf['sha256'])]:
            f = tk.Frame(info, bg=BG2)
            f.pack(fill='x', pady=1)
            tk.Label(f, text=f"{k}:", font=Font(family=MONO, size=8, weight='bold'),
                     fg=FG2, bg=BG2, width=10, anchor='w').pack(side='left')
            tk.Label(f, text=str(v), font=Font(family=MONO, size=8),
                     fg=FG, bg=BG2, anchor='w').pack(side='left')

        tk.Label(win, text="  File Preview:", font=Font(family=MONO, size=8, weight='bold'),
                 fg=ACCENT, bg=BG, anchor='w').pack(fill='x', padx=12, pady=(8, 2))
        preview_box = tk.Text(win, bg=BG3, fg=GREEN, font=Font(family=MONO, size=8),
                              relief='flat', bd=0, wrap='none')
        preview_box.pack(fill='both', expand=True, padx=12, pady=(0, 12))
        for line in sf.get('preview', []):
            preview_box.insert('end', line + '\n')
        preview_box.configure(state='disabled')

    # ── REPORT OPEN ────────────────────────────────────────────────────────────
    def _open_file(self, key):
        if self._report and self._report.get(key):
            path = self._report[key]
            try:    subprocess.Popen(['xdg-open', path])
            except: messagebox.showinfo("Report", f"Saved to:\n{path}")

    def _open_pdf(self):  self._open_file('_pdf_path')
    def _open_json(self): self._open_file('_json_path')
    def _open_csv(self):  self._open_file('_csv_path')


# ═══════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════
def main():
    root = tk.Tk()
    try:    root.iconbitmap(default='')
    except: pass
    try:    root.tk.call('tk', 'scaling', 1.2)
    except: pass
    app = FirmwareGuardApp(root)
    root.protocol('WM_DELETE_WINDOW', root.destroy)
    root.mainloop()


if __name__ == '__main__':
    main()
