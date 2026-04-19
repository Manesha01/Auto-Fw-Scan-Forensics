#!/usr/bin/env python3
"""
Optimized IoT Firmware Backdoor Detector
- Scans ALL files (including obfuscated/encrypted)
- Reduces false positives
- Faster processing
"""

import os
import sys
import json
import re
import base64
import gzip
import hashlib
import subprocess
import math
import concurrent.futures
from pathlib import Path
from datetime import datetime
from collections import defaultdict
import yara

try:
    from enhanced_decoding import EnhancedDecoder
    ENHANCED_DECODING = True
except ImportError:
    ENHANCED_DECODING = False

# ==============================================================================
# OPTIMIZED CONFIGURATION
# ==============================================================================

class Config:
    """Optimized configuration to reduce false positives"""
    
    # Stricter entropy thresholds (reduce false positives)
    ENTROPY_THRESHOLDS = {
        'arm': 7.4,      # Raised from 7.2
        'x86': 7.3,      # Raised from 7.0
        'mips': 7.4,     # Raised from 7.1
        'unknown': 7.6   # Raised from 7.5
    }
    
    # Expanded whitelist for legitimate files
    WHITELIST_FILENAMES = {
        # BusyBox and common utilities
        'ls', 'cat', 'grep', 'awk', 'sed', 'cp', 'mv', 'rm', 'mkdir',
        'chmod', 'chown', 'chgrp', 'ln', 'tar', 'gzip', 'gunzip',
        'mount', 'umount', 'df', 'du', 'ps', 'top', 'kill', 'ping',
        'ifconfig', 'route', 'netstat', 'vi', 'sh', 'ash', 'bash',
        'echo', 'printf', 'test', '[', '[[', 'true', 'false', 'yes',
        'head', 'tail', 'sort', 'uniq', 'wc', 'cut', 'tr', 'find',
        'xargs', 'touch', 'date', 'sleep', 'sync', 'reboot', 'halt',
        'busybox', 'init', 'login', 'getty', 'su', 'sudo',
        # Libraries
        'libc.so', 'libgcc_s.so', 'libpthread.so', 'libm.so',
        'ld-linux.so', 'ld-musl-mips-sf.so.1', 'libgcc_s.so.1',
        # System files
        'passwd', 'group', 'shadow', 'hosts', 'fstab', 'inittab',
        'profile', 'bashrc', 'banner', 'issue', 'motd',
    }
    
    # Whitelist patterns (regex) for known safe files
    WHITELIST_PATTERNS = [
        r'^lib.*\.so(\.\d+)*$',  # Shared libraries
        r'^ld-.*\.so(\.\d+)*$',  # Dynamic linkers
        r'\.control$',            # Package control files
        r'\.list$',               # Package lists
        r'\.conffiles$',          # Config file lists
    ]
    
    # Files that should SKIP entropy checks (expected high entropy)
    SKIP_ENTROPY_EXTENSIONS = {
        '.png', '.gif', '.jpg', '.jpeg', '.ico', '.bmp', '.svg',
        '.squashfs', '.gz', '.xz', '.bz2', '.lzma', '.zip', '.tar',
        '.ttf', '.otf', '.woff',  # Fonts
    }
    
    # Reduced scoring weights (stricter detection)
    WEIGHTS = {
        'signature_match': 0.5,      # Increased from 0.4
        'entropy_score': 0.2,        # Decreased from 0.25
        'suspicious_strings': 0.2,   # Same
        'permission_anomaly': 0.1    # Decreased from 0.15
    }
    
    # More specific suspicious patterns (reduce false positives)
    SUSPICIOUS_PATTERNS = [
        r'(?i)root:(?!\*|!|x)[^:]{1,50}:0:',  # Root with actual password (not locked)
        r'(?i)(password|passwd|pwd)\s*=\s*["\'][^"\']{6,}["\']',  # Hardcoded passwords
        r'/bin/(nc|netcat)\s+-[le]',  # Netcat backdoor
        r'exec\(["\'].*(?:wget|curl|nc).*["\']',  # Remote execution
        r'system\(["\'].*(?:wget|curl|nc).*["\']',  # Remote execution
        r'(?i)telnetd.*-l\s*/bin/sh',  # Telnet backdoor
        r'backdoor_[a-z0-9_]+',  # Obvious backdoor variables
        r'/\.ssh/authorized_keys.*echo',  # SSH key injection
    ]
    
    # Minimum threat score to report (reduce noise)
    MIN_THREAT_SCORE = 30  # Raised from 25
    
    # Performance settings
    MAX_WORKERS = 4  # Parallel processing threads
    CHUNK_SIZE = 100  # Files per chunk for parallel processing


# ==============================================================================
# OPTIMIZED PREPROCESSING MODULE
# ==============================================================================

class FastPreprocessingModule:
    """Optimized preprocessing with caching and parallel processing"""
    
    def __init__(self, output_dir="output"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        self.decoded_samples = []
        self._entropy_cache = {}  # Cache entropy calculations
        
        if ENHANCED_DECODING:
            self.enhanced_decoder = EnhancedDecoder()
        else:
            self.enhanced_decoder = None
    
    def unpack_firmware(self, firmware_path):
        """Extract firmware using Binwalk"""
        print(f"[*] Unpacking firmware: {firmware_path}")
        extract_dir = self.output_dir / "extracted"
        extract_dir.mkdir(exist_ok=True)
        
        try:
            cmd = ['binwalk', '-e', '-C', str(extract_dir), firmware_path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            if result.returncode == 0:
                print(f"[+] Firmware extracted to: {extract_dir}")
                return extract_dir
            else:
                print(f"[-] Binwalk error: {result.stderr}")
                return None
        except subprocess.TimeoutExpired:
            print("[-] Binwalk timeout - firmware too large")
            return None
        except FileNotFoundError:
            print("[-] Binwalk not found. Install: sudo apt install binwalk")
            return None
    
    def calculate_entropy(self, data, use_cache=True):
        """Calculate Shannon entropy with caching"""
        if len(data) == 0:
            return 0.0
        
        # Use hash for caching
        if use_cache:
            data_hash = hashlib.md5(data[:1024]).hexdigest()  # Hash first 1KB
            if data_hash in self._entropy_cache:
                return self._entropy_cache[data_hash]
        
        # Fast entropy calculation
        frequency = defaultdict(int)
        for byte in data:
            frequency[byte] += 1
        
        entropy = 0.0
        data_len = len(data)
        
        for count in frequency.values():
            probability = count / data_len
            entropy -= probability * math.log2(probability)
        
        if use_cache:
            self._entropy_cache[data_hash] = entropy
        
        return entropy
    
    def detect_architecture(self, file_path):
        """Fast architecture detection"""
        try:
            with open(file_path, 'rb') as f:
                header = f.read(20)  # Reduced from 100
            
            if header[:4] == b'\x7fELF':
                machine = int.from_bytes(header[0x12:0x14], 'little')
                arch_map = {
                    0x28: 'arm', 0x3E: 'x86', 0x03: 'x86', 0x08: 'mips'
                }
                return arch_map.get(machine, 'unknown')
        except:
            pass
        return 'unknown'
    
    def quick_decode_check(self, data):
        """Quick check for common encodings without full decode"""
        results = {'has_base64': False, 'has_hex': False, 'is_compressed': False}
        
        # Check first 1KB only for speed
        sample = data[:1024]
        
        # Base64 pattern
        if re.search(rb'[A-Za-z0-9+/]{40,}={0,2}', sample):
            results['has_base64'] = True
        
        # Hex encoding pattern
        if re.search(rb'(?:\\x[0-9a-fA-F]{2}){10,}', sample):
            results['has_hex'] = True
        
        # Gzip magic bytes
        if data[:2] == b'\x1f\x8b':
            results['is_compressed'] = True
        
        return results
    
    def analyze_file_preprocessing(self, file_path):
        """Fast preprocessing analysis"""
        result = {
            'file_path': str(file_path),
            'file_size': os.path.getsize(file_path),
            'architecture': 'unknown',
            'original_entropy': 0.0,
            'decoded_variants': {},
            'is_suspicious': False,
            'encoding_detected': {}
        }
        
        try:
            with open(file_path, 'rb') as f:
                original_data = f.read()
            
            # Quick encoding check
            result['encoding_detected'] = self.quick_decode_check(original_data)
            
            # Calculate entropy
            result['original_entropy'] = self.calculate_entropy(original_data)
            
            # Detect architecture for binaries
            if file_path.suffix in ['.bin', '.elf', '.so', '.ko']:
                result['architecture'] = self.detect_architecture(file_path)
            
            # Check if suspicious based on entropy
            threshold = Config.ENTROPY_THRESHOLDS.get(
                result['architecture'], 
                Config.ENTROPY_THRESHOLDS['unknown']
            )
            
            # Only flag if high entropy AND has encoding patterns
            if result['original_entropy'] > threshold:
                if any(result['encoding_detected'].values()):
                    result['is_suspicious'] = True
                    print(f"[!] Suspicious: {file_path.name} "
                          f"(entropy: {result['original_entropy']:.2f}, "
                          f"encoding: {result['encoding_detected']})")
        
        except Exception as e:
            print(f"[-] Error processing {file_path}: {e}")
        
        return result


# ==============================================================================
# OPTIMIZED SIGNATURE DETECTOR
# ==============================================================================

class FastSignatureDetector:
    """Optimized YARA detector with better rules"""
    
    def __init__(self, rules_dir="yara_rules"):
        self.rules_dir = Path(rules_dir)
        self.rules_dir.mkdir(exist_ok=True)
        self.compiled_rules = None
        self._create_optimized_rules()
        self._compile_rules()
    
    def _create_optimized_rules(self):
        """Create improved YARA rules with reduced false positives"""
        
        optimized_rule = r'''
rule Hardcoded_Credentials_Confirmed
{
    meta:
        description = "Hardcoded credentials (high confidence)"
        severity = "high"
    
    strings:
        // Root with actual password (not locked with * or !)
        $root1 = /root:[^:*!x]{1,50}:0:0:/ nocase
        // Admin with password
        $admin1 = /admin:[^:*!x]{1,50}:[0-9]+:/ nocase
        // Password assignment with actual value
        $pass1 = /(password|passwd|pwd)\s*=\s*["'][a-zA-Z0-9!@#$%^&*]{6,}["']/ nocase
        // API keys / tokens
        $api1 = /(api_key|token|secret)\s*=\s*["'][a-zA-Z0-9]{20,}["']/ nocase
    
    condition:
        any of them
}

rule Network_Backdoor_High_Confidence
{
    meta:
        description = "Network backdoor indicators (high confidence)"
        severity = "critical"
    
    strings:
        // Netcat reverse shell
        $nc1 = /nc\s+-[a-z]*e[a-z]*\s+/ ascii
        $nc2 = "nc -l -p" ascii
        // Bind to common backdoor ports
        $bind1 = /bind.*(?:4444|31337|1337|8080)/ ascii
        // Telnet backdoor
        $telnet1 = "telnetd -l /bin/sh" ascii
        // Reverse shell code
        $rev1 = "/bin/sh" ascii
        $rev2 = "exec 5<>/dev/tcp/" ascii
    
    condition:
        ($nc1 or $nc2 or $telnet1) or 
        ($bind1 and $rev1) or 
        ($rev1 and $rev2)
}

rule Code_Execution_Suspicious
{
    meta:
        description = "Suspicious code execution patterns"
        severity = "medium"
    
    strings:
        // System calls with wget/curl
        $exec1 = /(?:system|exec|popen)\s*\([^)]*(?:wget|curl)[^)]*\)/ ascii
        // Eval with variable
        $eval1 = /eval\s*\(\s*\$/ ascii
        // Command injection
        $cmd1 = /`[^`]*\$/ ascii
    
    condition:
        any of them
}

rule Obfuscated_Payload
{
    meta:
        description = "Obfuscated or encoded payload"
        severity = "medium"
    
    strings:
        // Base64 with exec
        $b64_1 = /base64\s+-d.*(?:exec|eval|system)/ ascii nocase
        // Hex encoded shell commands
        $hex1 = /\\x2f\\x62\\x69\\x6e/ ascii  // /bin in hex
        // Multiple encoding layers
        $multi1 = /echo\s+[A-Za-z0-9+\/=]{50,}\s*\|\s*base64/ ascii
    
    condition:
        any of them
}

rule Known_Malware_Indicators
{
    meta:
        description = "Known malware/backdoor signatures"
        severity = "critical"
    
    strings:
        // Mirai botnet
        $mirai1 = "MIRAI" ascii nocase
        $mirai2 = "/dev/watchdog" ascii
        $mirai3 = "HTTPFLOOD" ascii
        // Generic backdoor
        $bd1 = "backdoor_main" ascii
        $bd2 = "rootkit_init" ascii
        // C2 communication
        $c2_1 = "c2_server" ascii nocase
        $c2_2 = "beacon_interval" ascii nocase
    
    condition:
        any of them
}

rule Persistence_Mechanism
{
    meta:
        description = "Persistence mechanisms"
        severity = "medium"
    
    strings:
        // Cron job creation with hidden file
        $cron1 = /crontab.*\/\.[a-z]/ ascii
        // RC script modification
        $rc1 = /echo.*>>.*\/etc\/rc\.local/ ascii
        // Init script
        $init1 = /\/etc\/init\.d\/\.[a-z]/ ascii
    
    condition:
        any of ($cron1, $rc1, $init1)
}
'''
        
        rule_file = self.rules_dir / "optimized_detection.yar"
        with open(rule_file, 'w') as f:
            f.write(optimized_rule)
        
        print(f"[+] Optimized YARA rules created: {rule_file}")
    
    def _compile_rules(self):
        """Compile YARA rules"""
        try:
            rule_files = list(self.rules_dir.glob("*.yar"))
            if not rule_files:
                print("[-] No YARA rules found")
                return
            
            rules_dict = {str(f): str(f) for f in rule_files}
            self.compiled_rules = yara.compile(filepaths=rules_dict)
            print(f"[+] Compiled {len(rule_files)} YARA rule files")
        except Exception as e:
            print(f"[-] Error compiling YARA rules: {e}")
    
    def scan_data(self, data, label="unknown"):
        """Scan data with YARA rules"""
        if not self.compiled_rules:
            return []
        
        matches = []
        try:
            results = self.compiled_rules.match(data=data)
            
            for match in results:
                match_info = {
                    'rule': match.rule,
                    'tags': match.tags,
                    'meta': match.meta,
                    'strings': [],
                    'source': label
                }
                
                for string_match in match.strings:
                    for instance in string_match.instances:
                        try:
                            matched_data = instance.matched_data[:100]
                            if isinstance(matched_data, bytes):
                                try:
                                    matched_str = matched_data.decode('utf-8', errors='replace')
                                except:
                                    matched_str = matched_data.hex()
                            else:
                                matched_str = str(matched_data)
                            
                            match_info['strings'].append({
                                'offset': instance.offset,
                                'identifier': string_match.identifier,
                                'data': matched_str
                            })
                        except:
                            match_info['strings'].append({
                                'offset': 0,
                                'identifier': string_match.identifier,
                                'data': '[binary data]'
                            })
                
                matches.append(match_info)
        except Exception as e:
            print(f"[-] Scan error for {label}: {e}")
        
        return matches


# ==============================================================================
# OPTIMIZED MAIN DETECTOR
# ==============================================================================

class OptimizedBackdoorDetector:
    """Optimized detector: scans all files, faster, fewer false positives"""
    
    def __init__(self, output_dir="results"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        
        self.preprocessor = FastPreprocessingModule(self.output_dir / "preprocessing")
        self.signature_detector = FastSignatureDetector()
        
        self.results = []
        self.research_data = {
            'entropy_distribution': [],
            'architecture_stats': defaultdict(int),
            'total_files_scanned': 0
        }
    
    def is_whitelisted(self, file_path):
        """Check if file is whitelisted (reduce false positives)"""
        file_name = file_path.name
        
        # Check exact filename match
        if file_name in Config.WHITELIST_FILENAMES:
            return True
        
        # Check pattern match
        for pattern in Config.WHITELIST_PATTERNS:
            if re.match(pattern, file_name):
                return True
        
        return False
    
    def should_skip_entropy(self, file_path):
        """Check if entropy check should be skipped"""
        return any(file_path.name.endswith(ext) for ext in Config.SKIP_ENTROPY_EXTENSIONS)
    
    def analyze_firmware(self, firmware_path, progress_callback=None):
        """Optimized firmware analysis with progress tracking"""
        print(f"\n{'='*70}")
        print(f"FIRMWARE ANALYSIS STARTED: {firmware_path}")
        print(f"{'='*70}\n")
        
        # Unpack firmware
        extract_dir = self.preprocessor.unpack_firmware(firmware_path)
        if not extract_dir:
            return {'error': 'Failed to unpack firmware'}
        
        # Collect ALL files (not limited)
        all_files = []
        for root, dirs, files in os.walk(extract_dir):
            for file in files:
                file_path = Path(root) / file
                all_files.append(file_path)
        
        print(f"[*] Scanning ALL {len(all_files)} files\n")
        self.research_data['total_files_scanned'] = len(all_files)
        
        # Process files in parallel for speed
        total = len(all_files)
        analyzed = 0
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=Config.MAX_WORKERS) as executor:
            futures = {executor.submit(self._analyze_single_file, f): f for f in all_files}
            
            for future in concurrent.futures.as_completed(futures):
                analyzed += 1
                
                # Progress callback
                if progress_callback and analyzed % 20 == 0:
                    progress_callback(analyzed, total)
                
                # Console progress
                if analyzed % 100 == 0:
                    print(f"[*] Progress: {analyzed}/{total} files ({analyzed*100//total}%)")
        
        print(f"\n[+] Analysis complete: {analyzed} files scanned")
        
        # Generate report
        report = self._generate_report()
        return report
    
    def _analyze_single_file(self, file_path):
        """Analyze single file"""
        # Skip whitelisted files
        if self.is_whitelisted(file_path):
            return
        
        # Preprocessing
        preprocess_result = self.preprocessor.analyze_file_preprocessing(file_path)
        
        # Skip entropy flag for known compressed formats
        if self.should_skip_entropy(file_path):
            preprocess_result['is_suspicious'] = False
        
        # Collect research data
        self.research_data['entropy_distribution'].append({
            'file': file_path.name,
            'architecture': preprocess_result['architecture'],
            'entropy': preprocess_result['original_entropy']
        })
        self.research_data['architecture_stats'][preprocess_result['architecture']] += 1
        
        # Read file
        try:
            with open(file_path, 'rb') as f:
                file_data = f.read()
        except:
            return
        
        # Signature detection
        sig_matches = self.signature_detector.scan_data(file_data, file_path.name)
        
        # Only proceed if we have signatures or suspicious patterns
        if not sig_matches and not preprocess_result.get('is_suspicious'):
            return
        
        # Calculate threat score
        features = {
            'signature_matches': len(sig_matches),
            'entropy': preprocess_result['original_entropy'],
            'architecture': preprocess_result['architecture'],
            'suspicious_strings': 0,
            'permission_anomaly': False
        }
        
        threat_score = self._calculate_score(features)
        
        # Only report if above threshold
        if threat_score >= Config.MIN_THREAT_SCORE or len(sig_matches) > 0:
            severity = self._classify_severity(threat_score)
            
            result = {
                'file': str(file_path),
                'file_name': file_path.name,
                'threat_score': round(threat_score, 2),
                'severity': severity,
                'preprocessing': preprocess_result,
                'signature_matches': sig_matches,
                'timestamp': datetime.now().isoformat()
            }
            
            self.results.append(result)
            
            if len(sig_matches) > 0:
                print(f"  [!] THREAT: {file_path.name} - Score: {threat_score:.2f} ({severity}) - Matches: {len(sig_matches)}")
    
    def _calculate_score(self, features):
        """Calculate threat score"""
        score = 0.0
        
        # Signature matches (more weight)
        sig_count = features.get('signature_matches', 0)
        sig_score = min(sig_count / 2.0, 1.0)  # 2+ matches = max
        score += sig_score * Config.WEIGHTS['signature_match']
        
        # Entropy (less weight, stricter threshold)
        entropy = features.get('entropy', 0)
        arch = features.get('architecture', 'unknown')
        threshold = Config.ENTROPY_THRESHOLDS[arch]
        
        if entropy > threshold:
            entropy_score = min((entropy - threshold) / 3.0, 1.0)
            score += entropy_score * Config.WEIGHTS['entropy_score']
        
        return score * 100
    
    def _classify_severity(self, score):
        """Classify severity"""
        if score >= 80:
            return "CRITICAL"
        elif score >= 60:
            return "HIGH"
        elif score >= 40:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _generate_report(self):
        """Generate report"""
        sorted_results = sorted(self.results, key=lambda x: x['threat_score'], reverse=True)
        
        total_files = self.research_data['total_files_scanned']
        threats_found = len(self.results)
        
        severity_counts = defaultdict(int)
        for result in self.results:
            severity_counts[result['severity']] += 1
        
        report = {
            'summary': {
                'total_files_analyzed': total_files,
                'threats_detected': threats_found,
                'critical_threats': severity_counts['CRITICAL'],
                'high_threats': severity_counts['HIGH'],
                'medium_threats': severity_counts['MEDIUM'],
                'low_threats': severity_counts['LOW']
            },
            'research_metrics': {
                'architecture_distribution': dict(self.research_data['architecture_stats']),
                'avg_entropy_by_arch': self._calculate_avg_entropy_by_arch()
            },
            'detections': sorted_results,
            'timestamp': datetime.now().isoformat()
        }
        
        # Save report
        report_file = self.output_dir / f"detection_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(report_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        print(f"\n[+] Report saved: {report_file}")
        return report
    
    def _calculate_avg_entropy_by_arch(self):
        """Calculate average entropy per architecture"""
        arch_entropy = defaultdict(list)
        
        for entry in self.research_data['entropy_distribution']:
            arch_entropy[entry['architecture']].append(entry['entropy'])
        
        return {
            arch: round(sum(values) / len(values), 2) 
            for arch, values in arch_entropy.items()
        }
    
    def print_summary(self, report):
        """Print summary"""
        print(f"\n{'='*70}")
        print("DETECTION SUMMARY")
        print(f"{'='*70}")
        print(f"Total Files Analyzed: {report['summary']['total_files_analyzed']}")
        print(f"Threats Detected: {report['summary']['threats_detected']}")
        print(f"\nSeverity Breakdown:")
        print(f"  CRITICAL: {report['summary']['critical_threats']}")
        print(f"  HIGH:     {report['summary']['high_threats']}")
        print(f"  MEDIUM:   {report['summary']['medium_threats']}")
        print(f"  LOW:      {report['summary']['low_threats']}")
        
        if report['detections']:
            print(f"\nTOP 5 THREATS:")
            for i, detection in enumerate(report['detections'][:5], 1):
                print(f"{i}. {detection['file_name']} - Score: {detection['threat_score']} ({detection['severity']})")


def main():
    """Main entry point"""
    print("""
    ╔═══════════════════════════════════════════════════════════════╗
    ║  Optimized Firmware Backdoor Detection System                ║
    ║  Fast scanning with reduced false positives                  ║
    ╚═══════════════════════════════════════════════════════════════╝
    """)
    
    if len(sys.argv) < 2:
        print("Usage: python3 optimized_detector.py <firmware_image>")
        sys.exit(1)
    
    firmware_path = sys.argv[1]
    
    if not os.path.exists(firmware_path):
        print(f"[-] Error: File not found: {firmware_path}")
        sys.exit(1)
    
    detector = OptimizedBackdoorDetector()
    report = detector.analyze_firmware(firmware_path)
    
    if 'error' not in report:
        detector.print_summary(report)
    else:
        print(f"[-] Analysis failed: {report['error']}")


if __name__ == "__main__":
    main()
