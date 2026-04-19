#!/usr/bin/env python3
"""
FirmwareGuard — Graphical Firmware Backdoor Scanner
====================================================
One-click desktop app. Browse a .bin / .img / directory → Scan → View results.
No terminal needed.

Run:  python3 firmware_scanner_gui.py
      chmod +x firmware_scanner_gui.py && ./firmware_scanner_gui.py
"""

# ── stdlib ────────────────────────────────────────────────────────────────────
import os, re, sys, json, math, gzip, zlib, stat, time
import base64, codecs, hashlib, binascii, subprocess, threading, queue
import concurrent.futures
from pathlib import Path
from datetime import datetime
from collections import defaultdict
from urllib.parse import unquote_to_bytes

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

BG       = "#0b0e14"        # near-black background
BG2      = "#111520"        # panel background
BG3      = "#1a1f2e"        # card background
BORDER   = "#1e2a3a"        # borders
ACCENT   = "#00c8ff"        # primary accent (electric blue)
ACCENT2  = "#0077aa"        # secondary accent
GREEN    = "#00e676"        # success / LOW
AMBER    = "#ffab00"        # MEDIUM
ORANGE   = "#ff6d00"        # HIGH
RED      = "#ff1744"        # CRITICAL
MUTED    = "#4a5568"        # muted text
FG       = "#cdd6f4"        # primary foreground
FG2      = "#8892a4"        # secondary foreground
MONO     = "Courier New"
SANS     = "Liberation Sans"

SEV_COLOR = {
    "CRITICAL": RED,
    "HIGH":     ORANGE,
    "MEDIUM":   AMBER,
    "LOW":      GREEN,
}
SEV_BG = {
    "CRITICAL": "#2d0a12",
    "HIGH":     "#2d1800",
    "MEDIUM":   "#2d2200",
    "LOW":      "#0a2d14",
}


# ═══════════════════════════════════════════════════════════════════════════════
#  SCANNER ENGINE  (embedded — identical to smart_firmware_scanner.py)
# ═══════════════════════════════════════════════════════════════════════════════

class Config:
    MAX_WORKERS       = 8
    SAMPLE_HEAD_BYTES = 131_072
    SAMPLE_TAIL_BYTES = 65_536
    SAMPLE_MID_BYTES  = 65_536
    DEEP_READ_TRIGGER = 15
    FULL_READ_CAP     = 4_194_304
    MIN_REPORT_SCORE  = 30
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
        (rb'(?i)root:[^:*!x]{1,50}:0:0:',                   'hardcoded_root_cred',    2),
        (rb'(?i)(password|passwd|pwd)\s*=\s*["\'][^"\']{6,}["\']','hardcoded_password',2),
        (rb'(?i)\bnc\b\s+-[a-z]*e[a-z]*\s+',                'netcat_reverse_shell',   3),
        (rb'/bin/(?:nc|netcat)',                             'netcat_binary',          2),
        (rb'exec\s+5<>/dev/tcp/',                            'bash_tcp_redirect',      3),
        (rb'telnetd\s+-l\s+/bin/sh',                         'telnet_backdoor',        3),
        (rb'(?i)(?:MIRAI|HTTPFLOOD)',                         'mirai_botnet',           3),
        (rb'backdoor_main|rootkit_init',                     'explicit_backdoor',      3),
        (rb'(?i)c2_server|beacon_interval',                  'c2_comms',               2),
        (rb'/\.ssh/authorized_keys.*echo',                   'ssh_key_inject',         3),
        (rb'echo\s+[A-Za-z0-9+/]{40,}={0,2}\s*\|\s*base64\s+-d', 'b64_pipe_payload', 2),
        (rb'crontab\s+.*\./[a-z]',                           'hidden_cron',            2),
        (rb'(?i)(wget|curl)\s+http[s]?://\d{1,3}\.\d',      'dl_from_raw_ip',         2),
        (rb'(?i)iptables\s+-F',                              'firewall_flush',         1),
    ]
    COMPILED_RULES = [(re.compile(p), lbl, w) for p, lbl, w in HEURISTIC_RULES]


_YARA_SRC = r"""
rule Hardcoded_Credentials {
    meta: description = "Hardcoded credentials" severity = "high"
    strings:
        $r1 = /root:[^:*! ]{1,50}:0:0:/ nocase
        $r2 = /admin:[^:*! ]{1,50}:[0-9]+:/ nocase
        $r3 = /(password|passwd|pwd) *= *["'][a-zA-Z0-9!@#$]{6,}["']/ nocase
        $r4 = /(api_key|token|secret) *= *["'][a-zA-Z0-9]{20,}["']/ nocase
    condition: any of them
}
rule Network_Backdoor {
    meta: description = "Network backdoor" severity = "critical"
    strings:
        $nc1 = /nc -[a-z]*e[a-z]* / ascii
        $nc2 = "nc -l -p" ascii
        $ts1 = "telnetd -l /bin/sh" ascii
        $rv2 = "exec 5<>/dev/tcp/" ascii
        $bd1 = "4444" ascii
        $bd2 = "31337" ascii
        $rv1 = "/bin/sh" ascii
    condition:
        ($nc1 or $nc2 or $ts1) or (($bd1 or $bd2) and $rv1) or $rv2
}
rule Obfuscated_Payload {
    meta: description = "Encoded or obfuscated payload" severity = "medium"
    strings:
        $b1 = /base64 -d.*(exec|eval|system)/ ascii nocase
        $b2 = /echo [A-Za-z0-9+\/=]{50,} *\| *base64/ ascii
        $h1 = "\\x2f\\x62\\x69\\x6e" ascii
    condition: any of them
}
rule Persistence_Mechanism {
    meta: description = "Persistence mechanism" severity = "medium"
    strings:
        $c1 = /crontab.*\/\.[a-z]/ ascii
        $c2 = /echo.*>> *\/etc\/rc\.local/ ascii
        $c3 = /\/etc\/init\.d\/\.[a-z]/ ascii
    condition: any of ($c1, $c2, $c3)
}
rule Known_Malware {
    meta: description = "Known malware signature" severity = "critical"
    strings:
        $m1 = "MIRAI" nocase ascii
        $m2 = "HTTPFLOOD" ascii
        $m3 = "backdoor_main" ascii
        $m4 = "rootkit_init" ascii
        $m5 = "c2_server" nocase ascii
    condition: any of them
}
rule Code_Execution {
    meta: description = "Suspicious remote code execution" severity = "medium"
    strings:
        $e1 = /system *\([^)]{0,40}wget[^)]{0,40}\)/ ascii nocase
        $e2 = /system *\([^)]{0,40}curl[^)]{0,40}\)/ ascii nocase
        $e3 = /eval *\( *\$/ ascii
    condition: any of them
}
"""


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


class SmartFirmwareScanner:
    def __init__(self, output_dir='results', log_cb=None, prog_cb=None):
        self.out     = Path(output_dir)
        self.out.mkdir(parents=True, exist_ok=True)
        self.log_cb  = log_cb  or (lambda msg: None)
        self.prog_cb = prog_cb or (lambda d,t: None)
        self.triage  = BinaryTriage()
        self.entropy = EntropyEngine()
        self.decoder = DecodeEngine()
        self.perms   = PermissionAuditor()
        self.yara_rules = self._compile_yara()
        self._results = []
        self._stats   = defaultdict(int)
        self._lock    = threading.Lock()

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
        self.log_cb(f"[*] Queued {total} files for analysis")
        done = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=Config.MAX_WORKERS) as ex:
            futs = {ex.submit(self._analyse, fp): fp for fp in files}
            for fut in concurrent.futures.as_completed(futs):
                done += 1
                self.prog_cb(done, total)
        return self._build_report()

    def _analyse(self, fp):
        try:
            if self._whitelisted(fp):
                with self._lock: self._stats['wl'] += 1
                return None
            try:
                with open(fp,'rb') as fh: hdr = fh.read(16)
            except OSError: return None
            arch, ftype = self.triage.triage(hdr)
            ext      = fp.suffix.lower()
            force    = ext in Config.FORCE_SCAN_EXT or ftype in ('elf','script','pe')
            skip_ent = ext in Config.HIGH_ENTROPY_EXT or ftype in (
                'gzip','zip','bzip2','xz','squashfs','squashfs_le')

            sample   = self._read_sample(fp)
            e_flag, e_val = (False,0.0) if skip_ent else self.entropy.anomalous(sample, arch)
            str_hits = self._string_scan(sample)
            str_w    = sum(h['weight'] for h in str_hits)
            t2_score = (15 if e_flag else 0) + str_w*8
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
                hw = sum(h['weight'] for h in ds if h['weight']>=2)
                if dy or hw>=2:
                    decoded_threats.append({'method':lbl,'yara':dy,'strings':ds[:5]})

            perm   = self.perms.audit(fp)
            sha256 = hashlib.sha256(full).hexdigest()
            score  = self._score(yara_hits, e_val, arch, str_w,
                                  skip_ent, decoded_threats, perm['weight'])
            high_str_w = sum(h['weight'] for h in str_hits if h['weight']>=2)
            has_hard   = bool(yara_hits) or bool(decoded_threats) or high_str_w>=2
            if not has_hard:
                with self._lock: self._stats['fp_sup'] += 1
                return None

            sev = self._sev(score)
            rec = {
                'file': str(fp), 'file_name': fp.name,
                'file_type': ftype, 'architecture': arch,
                'sha256': sha256, 'size_bytes': fp.stat().st_size,
                'threat_score': round(score,1), 'severity': sev,
                'entropy': round(e_val,4), 'permissions': perm,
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
        except Exception as ex:
            with self._lock: self._stats['err'] += 1
            return None

    def _extract(self, fw):
        dst = self.out / 'extracted'
        dst.mkdir(parents=True, exist_ok=True)
        try:
            r = subprocess.run(['binwalk','-e','-C',str(dst),str(fw)],
                               capture_output=True, text=True, timeout=600)
            if r.returncode==0:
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
            with open(fp,'rb') as fh:
                head = fh.read(Config.SAMPLE_HEAD_BYTES)
                fh.seek(size//2); mid = fh.read(Config.SAMPLE_MID_BYTES)
                fh.seek(max(0,size-Config.SAMPLE_TAIL_BYTES))
                tail = fh.read(Config.SAMPLE_TAIL_BYTES)
            return head+mid+tail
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
                hits.append({'label':lbl,'weight':w,'offset':m.start(),
                             'snippet':m.group(0)[:80].decode('utf-8',errors='replace')})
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
                        try: v = raw.decode('utf-8',errors='replace')
                        except: v = raw.hex()
                        strs.append({'id':s.identifier,'off':inst.offset,'val':v})
                matches.append({'rule':m.rule,'sev':m.meta.get('severity','medium'),
                                'desc':m.meta.get('description',''),'strings':strs})
            return matches
        except: return []

    def _score(self, yara, entropy, arch, str_w, skip_ent, decoded, perm_w):
        sig = min(len(yara)/2.0, 1.0)
        thr = Config.ENTROPY_THRESH.get(arch, 7.6)
        ent = 0.0 if skip_ent else max(0, min((entropy-thr)/3.0, 1.0))
        s   = min(str_w/6.0, 1.0)
        p   = min(perm_w/3.0, 1.0)
        dec = min(len(decoded)/2.0, 1.0)
        score = (sig*Config.WEIGHTS['signature'] + ent*Config.WEIGHTS['entropy'] +
                 s*Config.WEIGHTS['strings']     + p*Config.WEIGHTS['permission'])*100
        score += dec*15
        if ent>0 and sig>0: score *= 1.15
        return min(score, 100.0)

    @staticmethod
    def _sev(sc):
        if sc>=80: return 'CRITICAL'
        if sc>=60: return 'HIGH'
        if sc>=40: return 'MEDIUM'
        return 'LOW'

    def _compile_yara(self):
        if not YARA_OK: return None
        try:
            r = yara.compile(source=_YARA_SRC)
            return r
        except Exception as e:
            return None

    def _build_report(self):
        sorted_r = sorted(self._results, key=lambda x: x['threat_score'], reverse=True)
        sev_c    = {s: sum(1 for r in self._results if r['severity']==s)
                    for s in ('CRITICAL','HIGH','MEDIUM','LOW')}
        report = {
            'meta': {'tool': 'FirmwareGuard v2.0',
                     'generated': datetime.now().isoformat()},
            'summary': {
                'total_files':   self._stats['total'],
                'whitelisted':   self._stats['wl'],
                'threats':       len(self._results),
                'fp_suppressed': self._stats['fp_sup'],
                'errors':        self._stats['err'],
                **sev_c},
            'detections': sorted_r,
        }
        ts   = datetime.now().strftime('%Y%m%d_%H%M%S')
        jout = self.out / f'report_{ts}.json'
        jout.write_text(json.dumps(report, indent=2))
        self.log_cb(f"[+] JSON  → {jout}")
        if PDF_OK:
            pout = self.out / f'report_{ts}.pdf'
            try:
                self._build_pdf(report, pout)
                self.log_cb(f"[+] PDF   → {pout}")
                report['_pdf_path'] = str(pout)
            except Exception as e:
                self.log_cb(f"[-] PDF failed: {e}")
        report['_json_path'] = str(jout)
        return report

    def _build_pdf(self, report, out_path):
        doc    = SimpleDocTemplate(str(out_path), pagesize=A4,
                                   leftMargin=2*cm, rightMargin=2*cm,
                                   topMargin=2*cm,  bottomMargin=2*cm)
        styles = getSampleStyleSheet()
        C      = rl_colors
        story  = []
        ts  = ParagraphStyle('T', parent=styles['Title'],
                              fontSize=20, textColor=C.HexColor('#1a1a2e'))
        h1  = ParagraphStyle('H1', parent=styles['Heading1'],
                              fontSize=13, textColor=C.HexColor('#16213e'),
                              spaceBefore=10)
        bo  = styles['Normal']
        sm  = ParagraphStyle('S', parent=styles['Normal'], fontSize=8)
        mo  = ParagraphStyle('M', parent=styles['Normal'],
                              fontName='Courier', fontSize=8)
        SC  = {'CRITICAL':C.HexColor('#c0392b'),'HIGH':C.HexColor('#e67e22'),
               'MEDIUM':C.HexColor('#d4ac0d'),'LOW':C.HexColor('#27ae60')}
        def hr(): return HRFlowable(width='100%',thickness=0.5,
                                    color=C.HexColor('#cccccc'),spaceAfter=4)
        def sp(n=6): return Spacer(1,n)

        story += [
            Paragraph('FirmwareGuard - Static Backdoor Signature Detection Scanner', ts),
            sp(2),
            Paragraph(f"Generated: {report['meta']['generated']}  |  "
                      f"Tool: {report['meta']['tool']}", sm),
            hr(), sp(6),
        ]
        s = report['summary']
        story.append(Paragraph('Executive Summary', h1))
        td = [['Metric','Value'],
              ['Total Files Scanned', str(s['total_files'])],
              ['Whitelisted (skipped)', str(s['whitelisted'])],
              ['Threats Detected', str(s['threats'])],
              ['False Positives Suppressed', str(s['fp_suppressed'])],
              ['CRITICAL', str(s['CRITICAL'])],
              ['HIGH', str(s['HIGH'])],
              ['MEDIUM', str(s['MEDIUM'])],
              ['LOW', str(s['LOW'])]]
        t = Table(td, colWidths=[9*cm,6*cm])
        t.setStyle(TableStyle([
            ('BACKGROUND',(0,0),(-1,0),C.HexColor('#1a1a2e')),
            ('TEXTCOLOR',(0,0),(-1,0),C.white),
            ('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),
            ('FONTSIZE',(0,0),(-1,-1),9),
            ('GRID',(0,0),(-1,-1),0.3,C.HexColor('#aaaaaa')),
            ('ROWBACKGROUNDS',(0,1),(-1,-1),[C.HexColor('#f5f5f5'),C.white])]))
        story += [t, PageBreak(), Paragraph('Threat Detections', h1), sp(4)]

        if not report['detections']:
            story.append(Paragraph('No threats detected.', bo))
        else:
            for idx, d in enumerate(report['detections'], 1):
                sev = d['severity']; clr = SC[sev]
                ht  = Table([[Paragraph(f'<b>#{idx} [{sev}] {d["file_name"]}</b>', bo),
                               Paragraph(f'<b>Score: {d["threat_score"]}</b>', bo)]],
                             colWidths=[12*cm, 4*cm])
                ht.setStyle(TableStyle([
                    ('BACKGROUND',(0,0),(-1,-1),clr),
                    ('TEXTCOLOR',(0,0),(-1,-1),C.white),
                    ('FONTNAME',(0,0),(-1,-1),'Helvetica-Bold'),
                    ('PADDING',(0,0),(-1,-1),5)]))
                rows = [['File',d['file']],['Type/Arch',f"{d['file_type']}/{d['architecture']}"],
                        ['SHA-256',d['sha256']],['Size',f"{d['size_bytes']:,} bytes"],
                        ['Entropy',str(d['entropy'])],
                        ['Perms',f"{d['permissions']['mode']}  {', '.join(d['permissions']['flags']) or 'none'}"]]
                dt2 = Table(rows, colWidths=[4*cm,12*cm])
                dt2.setStyle(TableStyle([
                    ('FONTSIZE',(0,0),(-1,-1),8),('FONTNAME',(0,0),(0,-1),'Helvetica-Bold'),
                    ('GRID',(0,0),(-1,-1),0.3,C.HexColor('#cccccc')),
                    ('ROWBACKGROUNDS',(0,0),(-1,-1),[C.HexColor('#f9f9f9'),C.white])]))
                story += [ht, dt2]
                if d['yara_matches']:
                    story += [sp(3), Paragraph('<b>YARA Matches</b>', sm)]
                    for ym in d['yara_matches']:
                        story.append(Paragraph(f"• <b>{ym['rule']}</b> [{ym['sev']}] {ym['desc']}", sm))
                        for st in ym['strings'][:2]:
                            story.append(Paragraph(f"  @{st['off']}  {st['val'][:70]}", mo))
                if d['string_hits']:
                    story += [sp(3), Paragraph('<b>Heuristic Hits</b>', sm)]
                    for sh in d['string_hits'][:5]:
                        story.append(Paragraph(f"• [{sh['label']}] w={sh['weight']}  {sh['snippet'][:70]}", sm))
                if d['decoded_threats']:
                    story += [sp(3), Paragraph('<b>Decoded-Layer Threats</b>', sm)]
                    for dt3 in d['decoded_threats']:
                        story.append(Paragraph(f"• method={dt3['method']}  yara={len(dt3['yara'])}  strings={len(dt3['strings'])}", sm))
                story.append(sp(10))
        story += [hr(), Paragraph(
            'All SHA-256 hashes computed at scan time. '
            'Manual verification of flagged files is recommended.', sm)]
        doc.build(story)


# ═══════════════════════════════════════════════════════════════════════════════
#  GUI APPLICATION
# ═══════════════════════════════════════════════════════════════════════════════

class BrowseDialog:
    """Small modal asking: firmware file or already-extracted directory?"""
    def __init__(self, parent):
        self.result = 'file'  # default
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

        def pick(val):
            self.result = val
            dlg.destroy()

        tk.Button(row, text="📦  Firmware Image\n(.bin / .img / .fw …)",
                  font=Font(family=MONO, size=9),
                  fg=FG, bg=BG3, activebackground=ACCENT2, activeforeground=FG,
                  relief='flat', bd=0, cursor='hand2',
                  width=22, pady=12,
                  command=lambda: pick('file')).pack(side='left', padx=(0,8))

        tk.Button(row, text="📂  Extracted Directory\n(already unpacked FS)",
                  font=Font(family=MONO, size=9),
                  fg=FG, bg=BG3, activebackground=ACCENT2, activeforeground=FG,
                  relief='flat', bd=0, cursor='hand2',
                  width=22, pady=12,
                  command=lambda: pick('dir')).pack(side='left')

        tk.Button(dlg, text="Cancel", font=Font(family=MONO, size=8),
                  fg=FG2, bg=BG2, relief='flat', bd=0, cursor='hand2',
                  command=dlg.destroy).pack(pady=(0,10))

        # Center over parent
        parent.update_idletasks()
        px, py = parent.winfo_x(), parent.winfo_y()
        pw, ph = parent.winfo_width(), parent.winfo_height()
        dlg.update_idletasks()
        dw, dh = dlg.winfo_width(), dlg.winfo_height()
        dlg.geometry(f"+{px+(pw-dw)//2}+{py+(ph-dh)//2}")
        dlg.wait_window()



class FirmwareGuardApp:
    def __init__(self, root):
        self.root    = root
        self.root.title("FirmwareGuard - Static Backdoor Signature Detection Scanner")
        self.root.geometry("1280x820")
        self.root.minsize(1000, 680)
        self.root.configure(bg=BG)

        # ── Fonts ──────────────────────────────────────────────────────────────
        self.font_title  = Font(family=MONO, size=18, weight='bold')
        self.font_head   = Font(family=MONO, size=11, weight='bold')
        self.font_body   = Font(family=MONO, size=9)
        self.font_small  = Font(family=MONO, size=8)
        self.font_badge  = Font(family=MONO, size=8, weight='bold')

        # State
        self._target_path  = tk.StringVar()
        self._output_dir   = tk.StringVar(value=str(Path.home() / 'firmware_results'))
        self._scan_running = False
        self._report       = None
        self._log_queue    = queue.Queue()
        self._prog_queue   = queue.Queue()
        self._detail_win   = None

        self._build_ui()
        self._poll_queues()

    # ── UI CONSTRUCTION ────────────────────────────────────────────────────────

    def _build_ui(self):
        # ── Header ─────────────────────────────────────────────────────────────
        hdr = tk.Frame(self.root, bg=BG2, height=64)
        hdr.pack(fill='x', side='top')
        hdr.pack_propagate(False)

        tk.Label(hdr, text="⬡ FirmwareGuard", font=self.font_title,
                 fg=ACCENT, bg=BG2, padx=20).pack(side='left', pady=12)
        tk.Label(hdr, text="Static Backdoor Signature Detection Scanner",
                 font=Font(family=MONO, size=9), fg=FG2, bg=BG2).pack(side='left')

        # Badges (right side of header)
        badge_frame = tk.Frame(hdr, bg=BG2)
        badge_frame.pack(side='right', padx=16)
        yara_txt = "YARA ✓" if YARA_OK else "YARA ✗"
        yara_clr = GREEN    if YARA_OK else AMBER
        pdf_txt  = "PDF ✓"  if PDF_OK  else "PDF ✗"
        pdf_clr  = GREEN    if PDF_OK   else AMBER
        for txt, clr in [(yara_txt, yara_clr), (pdf_txt, pdf_clr)]:
            tk.Label(badge_frame, text=f" {txt} ", font=self.font_badge,
                     fg=clr, bg=BG, padx=6, pady=2,
                     relief='flat').pack(side='left', padx=4)

        # ── Main layout: left panel + right panel ──────────────────────────────
        main = tk.Frame(self.root, bg=BG)
        main.pack(fill='both', expand=True, padx=0, pady=0)

        left  = tk.Frame(main, bg=BG, width=340)
        left.pack(side='left', fill='y', padx=(12,6), pady=12)
        left.pack_propagate(False)

        right = tk.Frame(main, bg=BG)
        right.pack(side='left', fill='both', expand=True, padx=(6,12), pady=12)

        self._build_left(left)
        self._build_right(right)

        # ── Status bar ─────────────────────────────────────────────────────────
        status = tk.Frame(self.root, bg=BG2, height=26)
        status.pack(fill='x', side='bottom')
        status.pack_propagate(False)
        self._status_var = tk.StringVar(value="Ready — select a firmware file or directory to begin.")
        tk.Label(status, textvariable=self._status_var, font=self.font_small,
                 fg=FG2, bg=BG2, anchor='w', padx=12).pack(fill='x')

    def _build_left(self, parent):
        def section(title):
            f = tk.Frame(parent, bg=BG2, relief='flat')
            f.pack(fill='x', pady=(0,8))
            tk.Label(f, text=title, font=self.font_badge,
                     fg=ACCENT, bg=BG2, padx=10, pady=6).pack(anchor='w')
            sep = tk.Frame(f, bg=BORDER, height=1)
            sep.pack(fill='x', padx=8)
            body = tk.Frame(f, bg=BG2)
            body.pack(fill='x', padx=8, pady=8)
            return body

        # ── Target selection ───────────────────────────────────────────────────
        tgt = section("TARGET")
        tk.Label(tgt, text="Firmware Image or Directory:",
                 font=self.font_small, fg=FG2, bg=BG2).pack(anchor='w')

        entry_row = tk.Frame(tgt, bg=BG2)
        entry_row.pack(fill='x', pady=(4,0))
        self._path_entry = tk.Entry(
            entry_row, textvariable=self._target_path,
            font=self.font_small, bg=BG3, fg=FG, insertbackground=ACCENT,
            relief='flat', bd=0)
        self._path_entry.pack(side='left', fill='x', expand=True, ipady=5, padx=(0,4))
        self._btn(entry_row, "Browse", self._browse_any, ACCENT2, "right")

        # ── Output directory ───────────────────────────────────────────────────
        out_sec = section("OUTPUT")
        tk.Label(out_sec, text="Save reports to:",
                 font=self.font_small, fg=FG2, bg=BG2).pack(anchor='w')
        out_row = tk.Frame(out_sec, bg=BG2)
        out_row.pack(fill='x', pady=(4,0))
        tk.Entry(out_row, textvariable=self._output_dir,
                 font=self.font_small, bg=BG3, fg=FG, insertbackground=ACCENT,
                 relief='flat', bd=0).pack(side='left', fill='x', expand=True, ipady=5, padx=(0,4))
        self._btn(out_row, "Browse", self._browse_output, ACCENT2, "right")

        # ── Action buttons ─────────────────────────────────────────────────────
        act = tk.Frame(parent, bg=BG)
        act.pack(fill='x', pady=(4,0))

        self._scan_btn = tk.Button(
            act, text="▶  SCAN FIRMWARE", font=Font(family=MONO,size=11,weight='bold'),
            fg=BG, bg=ACCENT, activebackground=FG, activeforeground=BG,
            relief='flat', bd=0, cursor='hand2', pady=12,
            command=self._start_scan)
        self._scan_btn.pack(fill='x', pady=(0,6))

        btn_row = tk.Frame(act, bg=BG)
        btn_row.pack(fill='x')
        self._open_pdf_btn = tk.Button(
            btn_row, text="📄 Open PDF", font=self.font_small,
            fg=ACCENT, bg=BG3, activebackground=BG2, activeforeground=ACCENT,
            relief='flat', bd=0, cursor='hand2', pady=6, state='disabled',
            command=self._open_pdf)
        self._open_pdf_btn.pack(side='left', fill='x', expand=True, padx=(0,4))

        self._open_json_btn = tk.Button(
            btn_row, text="{ } JSON", font=self.font_small,
            fg=ACCENT, bg=BG3, activebackground=BG2, activeforeground=ACCENT,
            relief='flat', bd=0, cursor='hand2', pady=6, state='disabled',
            command=self._open_json)
        self._open_json_btn.pack(side='left', fill='x', expand=True)

        # ── Progress ───────────────────────────────────────────────────────────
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
        self._progbar.pack(fill='x', pady=(4,0))

        # ── Summary counters ───────────────────────────────────────────────────
        cnt_sec = section("LAST SCAN")
        cnt_grid = tk.Frame(cnt_sec, bg=BG2)
        cnt_grid.pack(fill='x')
        self._cnt_vars = {}
        labels = [('TOTAL','Files',FG), ('CRITICAL','Critical',RED),
                  ('HIGH','High',ORANGE), ('MEDIUM','Medium',AMBER), ('LOW','Low',GREEN)]
        for col, (key, lbl, clr) in enumerate(labels):
            f = tk.Frame(cnt_grid, bg=BG3, width=54)
            f.pack(side='left', fill='x', expand=True, padx=2)
            f.pack_propagate(False)
            self._cnt_vars[key] = tk.StringVar(value='—')
            tk.Label(f, textvariable=self._cnt_vars[key],
                     font=Font(family=MONO,size=14,weight='bold'),
                     fg=clr, bg=BG3).pack(pady=(6,0))
            tk.Label(f, text=lbl, font=Font(family=MONO,size=7),
                     fg=FG2, bg=BG3).pack(pady=(0,6))

    def _build_right(self, parent):
        # ── Notebook: Results / Log ────────────────────────────────────────────
        nb = ttk.Notebook(parent)
        nb.pack(fill='both', expand=True)
        style = ttk.Style()
        style.configure('TNotebook', background=BG2, borderwidth=0)
        style.configure('TNotebook.Tab', background=BG3, foreground=FG2,
                        padding=[12,6], font=(MONO,9))
        style.map('TNotebook.Tab',
                  background=[('selected',BG2)],
                  foreground=[('selected',ACCENT)])

        # ── Tab 1: Results tree ────────────────────────────────────────────────
        res_frame = tk.Frame(nb, bg=BG2)
        nb.add(res_frame, text="  Detections  ")

        # Toolbar
        tb = tk.Frame(res_frame, bg=BG2)
        tb.pack(fill='x', padx=8, pady=(8,4))
        tk.Label(tb, text="Filter:", font=self.font_small, fg=FG2, bg=BG2).pack(side='left')
        self._filter_var = tk.StringVar()
        self._filter_var.trace_add('write', lambda *a: self._apply_filter())
        tk.Entry(tb, textvariable=self._filter_var,
                 font=self.font_small, bg=BG3, fg=FG,
                 insertbackground=ACCENT, relief='flat', bd=0,
                 width=20).pack(side='left', ipady=4, padx=6)

        # Severity filter buttons
        self._sev_filter = tk.StringVar(value='ALL')
        for sev in ('ALL','CRITICAL','HIGH','MEDIUM','LOW'):
            clr = SEV_COLOR.get(sev, FG2)
            tk.Radiobutton(tb, text=sev, variable=self._sev_filter, value=sev,
                           font=self.font_badge, fg=clr, bg=BG2,
                           selectcolor=BG3, activebackground=BG2,
                           command=self._apply_filter).pack(side='left', padx=3)

        tk.Button(tb, text="↕ Sort by Score", font=self.font_small,
                  fg=FG2, bg=BG3, activebackground=BG2,
                  relief='flat', bd=0, padx=8, pady=3, cursor='hand2',
                  command=self._sort_results).pack(side='right')

        # Tree
        cols = ('Severity','Score','File','Type','Arch','YARA','Decoded','SHA-256')
        tree_frame = tk.Frame(res_frame, bg=BG2)
        tree_frame.pack(fill='both', expand=True, padx=8, pady=(0,8))

        style.configure('Treeview',
                        background=BG3, foreground=FG, fieldbackground=BG3,
                        borderwidth=0, rowheight=24, font=(MONO,8))
        style.configure('Treeview.Heading',
                        background=BG2, foreground=ACCENT,
                        relief='flat', font=(MONO,8,'bold'))
        style.map('Treeview', background=[('selected','#1e3a5a')],
                  foreground=[('selected',FG)])

        self._tree = ttk.Treeview(tree_frame, columns=cols, show='headings',
                                  selectmode='browse')
        col_w = {'Severity':75,'Score':55,'File':220,'Type':65,
                 'Arch':55,'YARA':50,'Decoded':65,'SHA-256':130}
        for col in cols:
            self._tree.heading(col, text=col,
                               command=lambda c=col: self._sort_by(c))
            self._tree.column(col, width=col_w.get(col,100),
                              anchor='center' if col not in ('File','SHA-256') else 'w',
                              stretch=(col=='File'))

        vsb = ttk.Scrollbar(tree_frame, orient='vertical',
                             command=self._tree.yview)
        hsb = ttk.Scrollbar(tree_frame, orient='horizontal',
                             command=self._tree.xview)
        self._tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        vsb.pack(side='right', fill='y')
        hsb.pack(side='bottom', fill='x')
        self._tree.pack(fill='both', expand=True)
        self._tree.bind('<Double-1>', self._on_tree_dclick)
        self._tree.bind('<Return>', self._on_tree_dclick)

        # Colour tags for severity rows
        for sev in ('CRITICAL','HIGH','MEDIUM','LOW'):
            self._tree.tag_configure(sev, foreground=SEV_COLOR[sev])

        # ── Tab 2: Live Log ────────────────────────────────────────────────────
        log_frame = tk.Frame(nb, bg=BG)
        nb.add(log_frame, text="  Live Log  ")

        log_tb = tk.Frame(log_frame, bg=BG)
        log_tb.pack(fill='x', padx=8, pady=(8,4))
        tk.Button(log_tb, text="Clear", font=self.font_small,
                  fg=FG2, bg=BG3, activebackground=BG2, relief='flat',
                  bd=0, padx=8, pady=3, cursor='hand2',
                  command=lambda: self._log.delete('1.0','end')).pack(side='right')

        self._log = tk.Text(log_frame, bg=BG, fg=FG2, font=Font(family=MONO,size=8),
                            insertbackground=ACCENT, relief='flat', bd=0,
                            wrap='none', state='disabled')
        lvsb = ttk.Scrollbar(log_frame, orient='vertical', command=self._log.yview)
        lhsb = ttk.Scrollbar(log_frame, orient='horizontal', command=self._log.xview)
        self._log.configure(yscrollcommand=lvsb.set, xscrollcommand=lhsb.set)
        lvsb.pack(side='right', fill='y')
        lhsb.pack(side='bottom', fill='x')
        self._log.pack(fill='both', expand=True, padx=8, pady=(0,8))

        # Log color tags
        self._log.tag_configure('threat',  foreground=ORANGE)
        self._log.tag_configure('crit',    foreground=RED)
        self._log.tag_configure('ok',      foreground=GREEN)
        self._log.tag_configure('info',    foreground=ACCENT)
        self._log.tag_configure('muted',   foreground=MUTED)

        self._nb = nb

    # ── HELPERS ────────────────────────────────────────────────────────────────

    def _btn(self, parent, text, cmd, bg, side='left'):
        b = tk.Button(parent, text=text, font=self.font_small,
                      fg=FG, bg=bg, activebackground=BG2, activeforeground=FG,
                      relief='flat', bd=0, cursor='hand2', padx=8, pady=4,
                      command=cmd)
        b.pack(side=side, padx=2)
        return b

    def _log_msg(self, msg):
        self._log_queue.put(msg)

    def _prog_update(self, done, total):
        self._prog_queue.put((done, total))

    def _poll_queues(self):
        # Process log messages
        try:
            while True:
                msg = self._log_queue.get_nowait()
                self._write_log(msg)
        except queue.Empty: pass
        # Process progress updates
        try:
            while True:
                done, total = self._prog_queue.get_nowait()
                pct = int(done * 100 / total) if total else 0
                self._progbar['value'] = pct
                self._prog_label.config(text=f"  {done} / {total} files  ({pct}%)")
        except queue.Empty: pass
        self.root.after(60, self._poll_queues)

    def _write_log(self, msg):
        self._log.configure(state='normal')
        ts = datetime.now().strftime('%H:%M:%S')
        line = f"[{ts}]  {msg}\n"
        # colour by content
        if 'CRITICAL' in msg: tag = 'crit'
        elif any(x in msg for x in ('[!]','[HIGH]','[MEDIUM]')): tag = 'threat'
        elif any(x in msg for x in ('[+]','[*]')): tag = 'info'
        elif '[-]' in msg: tag = 'threat'
        else: tag = 'muted'
        self._log.insert('end', line, tag)
        self._log.see('end')
        self._log.configure(state='disabled')

    # ── FILE BROWSER ───────────────────────────────────────────────────────────

    def _browse_any(self):
        """Single smart browse: asks user which kind then opens the right dialog."""
        import tkinter.simpledialog as sd
        choice = BrowseDialog(self.root).result
        if choice == 'file':
            path = filedialog.askopenfilename(
                title="Select Firmware Image",
                filetypes=[
                    ("Firmware Images", "*.bin *.img *.fw *.trx *.chk *.rom *.squashfs"),
                    ("All Files", "*.*")])
        else:
            path = filedialog.askdirectory(
                title="Select Extracted Firmware Directory")
        if path:
            self._target_path.set(path)

    def _browse_file(self):
        path = filedialog.askopenfilename(
            title="Select Firmware Image",
            filetypes=[
                ("Firmware Images", "*.bin *.img *.fw *.trx *.chk *.rom *.squashfs"),
                ("All Files", "*.*")])
        if path: self._target_path.set(path)

    def _browse_dir(self):
        path = filedialog.askdirectory(title="Select Extracted Firmware Directory")
        if path: self._target_path.set(path)

    def _browse_output(self):
        path = filedialog.askdirectory(title="Select Output Directory")
        if path: self._output_dir.set(path)

    # ── SCAN ───────────────────────────────────────────────────────────────────

    def _start_scan(self):
        if self._scan_running:
            return
        target = self._target_path.get().strip()
        if not target:
            messagebox.showwarning("No Target", "Please select a firmware file or directory first.")
            return
        if not Path(target).exists():
            messagebox.showerror("Not Found", f"Path does not exist:\n{target}")
            return

        # Reset UI
        self._scan_btn.config(state='disabled', text="⏳  Scanning …", bg=MUTED)
        self._open_pdf_btn.config(state='disabled')
        self._open_json_btn.config(state='disabled')
        for key in self._cnt_vars: self._cnt_vars[key].set('…')
        self._tree.delete(*self._tree.get_children())
        self._progbar['value'] = 0
        self._report = None
        self._scan_running = True
        self._nb.select(1)  # switch to log tab


        threading.Thread(target=self._scan_worker, args=(target,), daemon=True).start()

    def _scan_worker(self, target):
        try:
            t0 = time.time()
            out = self._output_dir.get() or 'results'
            scanner = SmartFirmwareScanner(
                output_dir=out,
                log_cb=self._log_msg,
                prog_cb=self._prog_update)

            self._log_msg(f"[*] Target: {target}")
            p = Path(target)
            if p.is_dir():
                report = scanner.scan_directory(target)
            else:
                report = scanner.scan_firmware(target)

            elapsed = time.time() - t0
            if 'error' in report:
                self._log_msg(f"[-] Error: {report['error']}")
            else:
                s = report['summary']
                self._log_msg(f"[+] Scan complete in {elapsed:.1f}s")
                self._log_msg(f"[+] Files: {s['total_files']}  |  Threats: {s['threats']}  "
                              f"|  CRITICAL:{s['CRITICAL']}  HIGH:{s['HIGH']}  "
                              f"MEDIUM:{s['MEDIUM']}  LOW:{s['LOW']}")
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

        s = report['summary']
        self._prog_label.config(text=f"  Done — {elapsed:.1f}s")
        self._status_var.set(
            f"Scan complete in {elapsed:.1f}s  |  "
            f"{s['total_files']} files  |  {s['threats']} threats  |  "
            f"{s['fp_suppressed']} FP suppressed")

        # Update counters
        self._cnt_vars['TOTAL'].set(str(s['total_files']))
        for sev in ('CRITICAL','HIGH','MEDIUM','LOW'):
            self._cnt_vars[sev].set(str(s[sev]))

        # Populate results tree
        self._all_detections = report['detections']
        self._apply_filter()

        # Enable report buttons
        if report.get('_pdf_path'):
            self._open_pdf_btn.config(state='normal')
        if report.get('_json_path'):
            self._open_json_btn.config(state='normal')

        # Switch to results tab
        self._nb.select(0)

        # Flash scan button green briefly
        if s['threats'] == 0:
            self._scan_btn.config(bg=GREEN, text="✓  No Threats Found")
        else:
            self._scan_btn.config(bg=RED if s['CRITICAL'] else ORANGE,
                                   text=f"⚠  {s['threats']} Threats Detected")
        self.root.after(3000, lambda: self._scan_btn.config(
            bg=ACCENT, text="▶  SCAN FIRMWARE"))

    # ── RESULTS ────────────────────────────────────────────────────────────────

    def _populate_tree(self, detections):
        self._tree.delete(*self._tree.get_children())
        for d in detections:
            sev = d['severity']
            yara_n = len(d.get('yara_matches',[]))
            dec_n  = len(d.get('decoded_threats',[]))
            self._tree.insert('', 'end', iid=d['file'], tags=(sev,), values=(
                sev,
                f"{d['threat_score']:.1f}",
                d['file_name'],
                d['file_type'],
                d['architecture'],
                str(yara_n),
                str(dec_n),
                d['sha256'][:20] + '…',
            ))

    def _apply_filter(self, *args):
        if not hasattr(self, '_all_detections'): return
        txt = self._filter_var.get().lower()
        sev = self._sev_filter.get()
        filtered = [d for d in self._all_detections
                    if (sev=='ALL' or d['severity']==sev) and
                       (not txt or txt in d['file_name'].lower() or
                        txt in d['file_type'].lower())]
        self._populate_tree(filtered)

    _sort_asc = True
    def _sort_results(self):
        self._sort_asc = not self._sort_asc
        items = [(self._tree.set(i,'Score'), i) for i in self._tree.get_children()]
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
        det = next((d for d in self._all_detections if d['file']==iid), None)
        if det: self._show_detail(det)

    # ── DETAIL WINDOW ──────────────────────────────────────────────────────────

    def _show_detail(self, det):
        if self._detail_win and self._detail_win.winfo_exists():
            self._detail_win.destroy()

        win = tk.Toplevel(self.root)
        win.title(f"Detail — {det['file_name']}")
        win.geometry("800x640")
        win.configure(bg=BG)
        self._detail_win = win

        sev  = det['severity']
        sclr = SEV_COLOR[sev]

        # Header
        hdr = tk.Frame(win, bg=SEV_BG.get(sev, BG2))
        hdr.pack(fill='x')
        tk.Label(hdr, text=f"  [{sev}]  {det['file_name']}",
                 font=Font(family=MONO,size=13,weight='bold'),
                 fg=sclr, bg=SEV_BG.get(sev,BG2), pady=10, padx=10).pack(side='left')
        tk.Label(hdr, text=f"Score: {det['threat_score']}",
                 font=Font(family=MONO,size=12,weight='bold'),
                 fg=sclr, bg=SEV_BG.get(sev,BG2), pady=10, padx=16).pack(side='right')

        # Scrollable body
        canvas = tk.Canvas(win, bg=BG, highlightthickness=0)
        vsb = ttk.Scrollbar(win, orient='vertical', command=canvas.yview)
        canvas.configure(yscrollcommand=vsb.set)
        vsb.pack(side='right', fill='y')
        canvas.pack(fill='both', expand=True)
        body = tk.Frame(canvas, bg=BG)
        cw = canvas.create_window((0,0), window=body, anchor='nw')
        body.bind('<Configure>', lambda e: canvas.configure(
            scrollregion=canvas.bbox('all')))
        canvas.bind('<Configure>', lambda e: canvas.itemconfig(cw, width=e.width))

        def row(parent, k, v, mono=False):
            f = tk.Frame(parent, bg=BG2)
            f.pack(fill='x', padx=12, pady=1)
            tk.Label(f, text=f"{k}:", font=Font(family=MONO,size=8,weight='bold'),
                     fg=FG2, bg=BG2, width=16, anchor='w').pack(side='left')
            fnt = Font(family=MONO,size=8) if mono else Font(family=MONO,size=8)
            tk.Label(f, text=str(v), font=fnt, fg=FG, bg=BG2,
                     anchor='w', wraplength=560, justify='left').pack(side='left', fill='x')

        def section_head(txt):
            f = tk.Frame(body, bg=BG)
            f.pack(fill='x', padx=12, pady=(12,2))
            tk.Label(f, text=f"── {txt}", font=Font(family=MONO,size=9,weight='bold'),
                     fg=ACCENT, bg=BG).pack(side='left')

        section_head("File Info")
        row(body, "Path",         det['file'])
        row(body, "Type / Arch",  f"{det['file_type']} / {det['architecture']}")
        row(body, "Size",         f"{det['size_bytes']:,} bytes")
        row(body, "Entropy",      det['entropy'])
        row(body, "Permissions",  f"{det['permissions']['mode']}   "
                                  f"flags: {', '.join(det['permissions']['flags']) or 'none'}")
        row(body, "SHA-256",      det['sha256'], mono=True)
        row(body, "Scanned",      det['timestamp'])

        if det['yara_matches']:
            section_head(f"YARA Matches ({len(det['yara_matches'])})")
            for ym in det['yara_matches']:
                f = tk.Frame(body, bg=BG3, relief='flat')
                f.pack(fill='x', padx=12, pady=2)
                tk.Label(f, text=f"  {ym['rule']}",
                         font=Font(family=MONO,size=9,weight='bold'),
                         fg=SEV_COLOR.get(ym['sev'].upper(), AMBER), bg=BG3,
                         pady=4).pack(anchor='w')
                tk.Label(f, text=f"  [{ym['sev']}]  {ym['desc']}",
                         font=Font(family=MONO,size=8), fg=FG2, bg=BG3).pack(anchor='w')
                for st in ym['strings'][:4]:
                    tk.Label(f, text=f"    @{st['off']:>8}  {st['val'][:80]}",
                             font=Font(family=MONO,size=7),
                             fg=MUTED, bg=BG3, anchor='w').pack(anchor='w')

        if det['string_hits']:
            section_head(f"Heuristic String Hits ({len(det['string_hits'])})")
            for sh in det['string_hits'][:10]:
                wclr = {1:AMBER, 2:ORANGE, 3:RED}.get(sh['weight'], FG)
                f = tk.Frame(body, bg=BG2)
                f.pack(fill='x', padx=12, pady=1)
                tk.Label(f, text=f"  w={sh['weight']}  [{sh['label']}]",
                         font=Font(family=MONO,size=8,weight='bold'),
                         fg=wclr, bg=BG2, width=28, anchor='w').pack(side='left')
                tk.Label(f, text=f"@{sh['offset']}  {sh['snippet'][:80]}",
                         font=Font(family=MONO,size=7), fg=FG2, bg=BG2,
                         anchor='w').pack(side='left', fill='x')

        if det['decoded_threats']:
            section_head(f"Decoded-Layer Threats ({len(det['decoded_threats'])})")
            for dt2 in det['decoded_threats']:
                f = tk.Frame(body, bg=BG3, relief='flat')
                f.pack(fill='x', padx=12, pady=2)
                tk.Label(f, text=f"  Method: {dt2['method']}   "
                                 f"YARA hits: {len(dt2['yara'])}   "
                                 f"String hits: {len(dt2['strings'])}",
                         font=Font(family=MONO,size=8,weight='bold'),
                         fg=ORANGE, bg=BG3, pady=4).pack(anchor='w')
                for s2 in dt2['strings'][:3]:
                    tk.Label(f, text=f"    [{s2['label']}]  {s2['snippet'][:70]}",
                             font=Font(family=MONO,size=7), fg=FG2, bg=BG3).pack(anchor='w')

        # Copy SHA-256 button
        btn_row = tk.Frame(body, bg=BG)
        btn_row.pack(fill='x', padx=12, pady=12)
        tk.Button(btn_row, text="Copy SHA-256", font=Font(family=MONO,size=8),
                  fg=ACCENT, bg=BG3, relief='flat', bd=0, padx=10, pady=4,
                  cursor='hand2',
                  command=lambda: (win.clipboard_clear(),
                                   win.clipboard_append(det['sha256']))).pack(side='left', padx=4)
        tk.Button(btn_row, text="Close", font=Font(family=MONO,size=8),
                  fg=FG2, bg=BG3, relief='flat', bd=0, padx=10, pady=4,
                  cursor='hand2', command=win.destroy).pack(side='left')

    # ── REPORT ACTIONS ─────────────────────────────────────────────────────────

    def _open_pdf(self):
        if self._report and self._report.get('_pdf_path'):
            path = self._report['_pdf_path']
            try:
                subprocess.Popen(['xdg-open', path])
            except: messagebox.showinfo("PDF Report", f"Report saved to:\n{path}")

    def _open_json(self):
        if self._report and self._report.get('_json_path'):
            path = self._report['_json_path']
            try:
                subprocess.Popen(['xdg-open', path])
            except: messagebox.showinfo("JSON Report", f"Report saved to:\n{path}")


# ═══════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    root = tk.Tk()
    # Try to set window icon (suppress errors on headless)
    try:
        root.iconbitmap(default='')
    except: pass

    # DPI awareness on Linux
    try:
        root.tk.call('tk', 'scaling', 1.2)
    except: pass

    app = FirmwareGuardApp(root)
    root.protocol('WM_DELETE_WINDOW', root.destroy)
    root.mainloop()


if __name__ == '__main__':
    main()
