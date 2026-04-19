#!/usr/bin/env python3


import os
import sys
import json
import re
import base64
import gzip
import hashlib
import subprocess
import math
from pathlib import Path
from datetime import datetime
from collections import defaultdict
import yara

# Try to import enhanced decoder
try:
    from enhanced_decoding import EnhancedDecoder
    ENHANCED_DECODING = True
except ImportError:
    ENHANCED_DECODING = False
    print("[!] Enhanced decoding module not found. Using basic decoding.")

# ==============================================================================
# CONFIGURATION SECTION
# ==============================================================================

class Config:
    """Configuration constants for the detection module"""
    
    # Entropy thresholds for different architectures (Research metric)
    ENTROPY_THRESHOLDS = {
        'arm': 7.2,      # Typical for ARM binaries
        'x86': 7.0,      # Typical for x86 binaries
        'mips': 7.1,     # Typical for MIPS binaries
        'unknown': 7.5   # Raised to reduce FP on compressed files
    }
    
    # Whitelist of known legitimate files (reduce false positives)
    WHITELIST_FILENAMES = {
        # BusyBox commands
        'ls', 'cat', 'grep', 'awk', 'sed', 'cp', 'mv', 'rm', 'mkdir',
        'chmod', 'chown', 'chgrp', 'ln', 'tar', 'gzip', 'gunzip',
        'mount', 'umount', 'df', 'du', 'ps', 'top', 'kill', 'ping',
        'ifconfig', 'route', 'netstat', 'vi', 'sh', 'ash', 'bash',
        'echo', 'printf', 'test', '[', '[[', 'true', 'false', 'yes',
        'head', 'tail', 'sort', 'uniq', 'wc', 'cut', 'tr', 'find',
        'xargs', 'touch', 'date', 'sleep', 'sync', 'reboot', 'halt',
        # Common system binaries
        'busybox', 'ld-musl-mips-sf.so.1', 'libgcc_s.so.1',
        # Compressed files (high entropy is expected)
        '.squashfs', '.gz', '.xz', '.bz2', '.lzma',
    }
    
    # File extensions to skip entropy checks (compressed = high entropy expected)
    SKIP_ENTROPY_EXTENSIONS = {'.png', '.gif', '.jpg', '.jpeg', '.ico', '.squashfs', '.gz'}
    
    # Scoring weights (Research-based tuning)
    WEIGHTS = {
        'signature_match': 0.4,
        'entropy_score': 0.25,
        'suspicious_strings': 0.2,
        'permission_anomaly': 0.15
    }
    
    # Known suspicious patterns (expand based on research)
    SUSPICIOUS_PATTERNS = [
        r'(?i)(root|admin):[\w\d]{0,20}',  # Hardcoded credentials
        r'(?i)(password|passwd|pwd)\s*=\s*["\'][\w\d]+["\']',
        r'/bin/(sh|bash|nc|netcat)',  # Shell access
        r'(?i)(telnet|ftp).*\d{1,5}',  # Network services
        r'(?i)(backdoor|malware|exploit)',
        r'exec\(["\'].*["\']',  # Code execution
        r'system\(["\'].*["\']'
    ]
    
    # File extensions to analyze
    TARGET_EXTENSIONS = [
        '.bin', '.elf', '.so', '.ko',  # Binaries
        '.sh', '.py', '.php', '.pl',    # Scripts
        '.cfg', '.conf', '.ini'          # Configs
    ]


# ==============================================================================
# PREPROCESSING MODULE - CORE RESEARCH COMPONENT
# ==============================================================================

class PreprocessingModule:
    """
    Handles firmware unpacking, decoding, and entropy analysis
    RESEARCH FOCUS: RQ1 - Multi-layer preprocessing effectiveness
    """
    
    def __init__(self, output_dir="output"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        self.decoded_samples = []
        
        # Initialize enhanced decoder if available
        if ENHANCED_DECODING:
            self.enhanced_decoder = EnhancedDecoder()
        else:
            self.enhanced_decoder = None
        
    def unpack_firmware(self, firmware_path):
        """
        Extract firmware using Binwalk
        
        Args:
            firmware_path: Path to firmware image
            
        Returns:
            Path to extraction directory
        """
        print(f"[*] Unpacking firmware: {firmware_path}")
        extract_dir = self.output_dir / "extracted"
        extract_dir.mkdir(exist_ok=True)
        
        try:
            # Run binwalk extraction
            cmd = ['binwalk', '-e', '-C', str(extract_dir), firmware_path]
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                print(f"[+] Firmware extracted to: {extract_dir}")
                return extract_dir
            else:
                print(f"[-] Binwalk error: {result.stderr}")
                return None
                
        except FileNotFoundError:
            print("[-] Binwalk not found. Please install: sudo apt install binwalk")
            return None
    
    def calculate_entropy(self, data):
        """
        Calculate Shannon entropy of byte data
        RESEARCH METRIC: Used to detect obfuscation/encryption
        
        Args:
            data: Bytes to analyze
            
        Returns:
            float: Entropy value (0-8)
        """
        if len(data) == 0:
            return 0.0
        
        # Count byte frequency
        frequency = defaultdict(int)
        for byte in data:
            frequency[byte] += 1
        
        # Calculate Shannon entropy
        entropy = 0.0
        data_len = len(data)
        
        for count in frequency.values():
            probability = count / data_len
            entropy -= probability * math.log2(probability)
        
        return entropy
    
    def detect_architecture(self, file_path):
        """
        Detect CPU architecture from binary
        RESEARCH COMPONENT: Architecture-specific entropy thresholds
        
        Args:
            file_path: Path to binary file
            
        Returns:
            str: Architecture type (arm, x86, mips, unknown)
        """
        try:
            with open(file_path, 'rb') as f:
                header = f.read(100)
            
            # ELF magic number check
            if header[:4] == b'\x7fELF':
                # e_machine field at offset 0x12
                machine = int.from_bytes(header[0x12:0x14], 'little')
                
                arch_map = {
                    0x28: 'arm',    # ARM
                    0x3E: 'x86',    # x86-64
                    0x03: 'x86',    # x86
                    0x08: 'mips'    # MIPS
                }
                
                return arch_map.get(machine, 'unknown')
        except:
            pass
        
        return 'unknown'
    
    def multi_layer_decode(self, data):
        """
        Apply multiple decoding techniques in sequence
        RESEARCH FOCUS: RQ1 - Optimal decoding sequence
        
        Uses enhanced decoder if available, otherwise falls back to basic
        """
        # Use enhanced decoder if available
        if self.enhanced_decoder:
            decoded = self.enhanced_decoder.decode_all(data)
            
            # Convert to expected format
            decoded_variants = {
                'original': data,
                'base64': decoded.get('base64'),
                'xor': None,
                'gzip': decoded.get('gzip'),
                'embedded_base64': decoded.get('embedded_base64'),
                'entropy_metrics': {}
            }
            
            # Get best XOR result if any
            if decoded.get('xor'):
                # Take first XOR result
                first_key = list(decoded['xor'].keys())[0]
                decoded_variants['xor'] = decoded['xor'][first_key]
            
            # Calculate entropy for decoded variants
            for name, variant_data in decoded_variants.items():
                if variant_data and name not in ['entropy_metrics', 'embedded_base64']:
                    decoded_variants['entropy_metrics'][name] = self.calculate_entropy(variant_data)
            
            return decoded_variants
        
        # Fallback to basic decoding
        decoded_variants = {
            'original': data,
            'base64': None,
            'xor': None,
            'gzip': None,
            'entropy_metrics': {}
        }
        
        # Layer 1: Base64 decode
        try:
            decoded = base64.b64decode(data, validate=True)
            if decoded != data and len(decoded) > 10:
                decoded_variants['base64'] = decoded
                decoded_variants['entropy_metrics']['base64'] = self.calculate_entropy(decoded)
        except:
            pass
        
        # Layer 2: XOR with common keys
        xor_keys = [0xFF, 0xAA, 0x55, 0x42]  # Common obfuscation keys
        for key in xor_keys:
            xor_result = bytes([b ^ key for b in data])
            # Check if result looks like printable text (indicator of successful decode)
            if sum(32 <= b < 127 for b in xor_result[:100]) > 50:
                decoded_variants['xor'] = xor_result
                decoded_variants['entropy_metrics']['xor'] = self.calculate_entropy(xor_result)
                break
        
        # Layer 3: Gzip decompression
        try:
            decompressed = gzip.decompress(data)
            decoded_variants['gzip'] = decompressed
            decoded_variants['entropy_metrics']['gzip'] = self.calculate_entropy(decompressed)
        except:
            pass
        
        return decoded_variants
    
    def analyze_file_preprocessing(self, file_path):
        """
        Comprehensive preprocessing analysis of a single file
        RESEARCH DATA COLLECTION: Entropy, architecture, decoded variants
        
        Args:
            file_path: Path to file
            
        Returns:
            dict: Preprocessing metrics and decoded data
        """
        result = {
            'file_path': str(file_path),
            'file_size': os.path.getsize(file_path),
            'architecture': 'unknown',
            'original_entropy': 0.0,
            'decoded_variants': {},
            'is_suspicious': False
        }
        
        try:
            # Read file content
            with open(file_path, 'rb') as f:
                original_data = f.read()
            
            # Calculate original entropy
            result['original_entropy'] = self.calculate_entropy(original_data)
            
            # Detect architecture for binaries
            if file_path.suffix in ['.bin', '.elf', '.so']:
                result['architecture'] = self.detect_architecture(file_path)
            
            # Multi-layer decoding
            decoded = self.multi_layer_decode(original_data)
            result['decoded_variants'] = decoded['entropy_metrics']
            
            # Determine if suspicious based on entropy
            threshold = Config.ENTROPY_THRESHOLDS.get(
                result['architecture'], 
                Config.ENTROPY_THRESHOLDS['unknown']
            )
            
            if result['original_entropy'] > threshold:
                result['is_suspicious'] = True
                print(f"[!] High entropy detected: {file_path.name} "
                      f"({result['original_entropy']:.2f} > {threshold})")
            
            # Store decoded data for signature scanning
            self.decoded_samples.append({
                'path': file_path,
                'variants': decoded
            })
            
        except Exception as e:
            print(f"[-] Error processing {file_path}: {e}")
        
        return result


# ==============================================================================
# SIGNATURE DETECTION MODULE
# ==============================================================================

class SignatureDetector:
    """
    YARA-based signature detection with custom rules
    RESEARCH FOCUS: RQ2 - Signature confidence scoring
    """
    
    def __init__(self, rules_dir="yara_rules"):
        self.rules_dir = Path(rules_dir)
        self.rules_dir.mkdir(exist_ok=True)
        self.compiled_rules = None
        self._create_default_rules()
        self._compile_rules()
    
    def _create_default_rules(self):
        """Create default YARA rules for common backdoors"""
        
        default_rule = r'''
rule Hardcoded_Credentials
{
    meta:
        description = "Detects hardcoded credentials in firmware"
        severity = "high"
    
    strings:
        $cred1 = /root:[^:*]{1,50}:[0-9]/ nocase
        $cred2 = /admin:[^:*]{1,50}:[0-9]/ nocase
        $cred3 = /(password|passwd)\s*=\s*["'][^"']{4,50}["']/ nocase
        $cred4 = "default_password" ascii nocase
        $cred5 = "hardcoded" ascii nocase
    
    condition:
        any of them
}

rule Suspicious_Network_Backdoor
{
    meta:
        description = "Detects suspicious network backdoor patterns"
        severity = "high"
    
    strings:
        $net1 = "nc -e" ascii
        $net2 = "nc -l" ascii
        $net3 = "netcat -e" ascii
        $net4 = /bind\s*\(\s*[^)]*\s*4444/ ascii
        $net5 = /connect\s*\(\s*[^)]*\s*(4444|1337|31337)/ ascii
        $net6 = "reverse shell" ascii nocase
        $net7 = "bind shell" ascii nocase
    
    condition:
        any of them
}

rule Suspicious_Code_Execution
{
    meta:
        description = "Detects suspicious code execution patterns"
        severity = "medium"
    
    strings:
        $exec1 = /system\s*\(\s*["'][^"']*\$/ ascii
        $exec2 = /eval\s*\(\s*\$_/ ascii
        $exec3 = /exec\s*\(\s*\$_/ ascii
        $exec4 = "subprocess.call" ascii
        $exec5 = "os.system" ascii
    
    condition:
        any of them
}

rule Known_Backdoor_Indicators
{
    meta:
        description = "Known backdoor identifiers and signatures"
        severity = "critical"
    
    strings:
        $bd1 = "backdoor" ascii nocase fullword
        $bd2 = "rootkit" ascii nocase fullword
        $bd3 = "trojan" ascii nocase fullword
        $bd4 = "c2_server" ascii nocase
        $bd5 = "reverse_tcp" ascii nocase
        $bd6 = "meterpreter" ascii nocase
    
    condition:
        any of them
}

rule Suspicious_Persistence
{
    meta:
        description = "Detects persistence mechanisms"
        severity = "medium"
    
    strings:
        $p1 = "/etc/rc.local" ascii
        $p2 = "crontab -" ascii
        $p3 = "/etc/init.d" ascii
        $hidden = /\/\.[a-z]{1,10}$/ ascii
    
    condition:
        ($p1 or $p2 or $p3) and $hidden
}
'''
        
        rule_file = self.rules_dir / "backdoor_detection.yar"
        with open(rule_file, 'w') as f:
            f.write(default_rule)
        
        print(f"[+] Default YARA rules created: {rule_file}")
    
    def _compile_rules(self):
        """Compile all YARA rules in directory"""
        try:
            rule_files = list(self.rules_dir.glob("*.yar"))
            
            if not rule_files:
                print("[-] No YARA rules found")
                return
            
            # Compile rules
            rules_dict = {str(f): str(f) for f in rule_files}
            self.compiled_rules = yara.compile(filepaths=rules_dict)
            print(f"[+] Compiled {len(rule_files)} YARA rule files")
            
        except Exception as e:
            print(f"[-] Error compiling YARA rules: {e}")
    
    def scan_data(self, data, label="unknown"):
        """
        Scan data with YARA rules
        
        Args:
            data: Bytes to scan
            label: Identifier for the data source
            
        Returns:
            list: Matched rules with metadata
        """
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
                
                # Extract matched strings (convert bytes to string for JSON)
                for string_match in match.strings:
                    for instance in string_match.instances:
                        try:
                            # Try to decode as UTF-8, fallback to hex representation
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
                        except Exception as e:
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
# FEATURE EXTRACTION MODULE
# ==============================================================================

class FeatureExtractor:
    """
    Extract heuristic features for scoring
    RESEARCH COMPONENT: Multi-feature analysis
    """
    
    def extract_suspicious_strings(self, data):
        """
        Search for suspicious string patterns using regex
        
        Args:
            data: Bytes to analyze
            
        Returns:
            list: Found suspicious strings
        """
        findings = []
        
        try:
            # Convert to string (try UTF-8, fallback to latin-1)
            try:
                text = data.decode('utf-8', errors='ignore')
            except:
                text = data.decode('latin-1', errors='ignore')
            
            # Apply regex patterns
            for pattern in Config.SUSPICIOUS_PATTERNS:
                matches = re.finditer(pattern, text)
                for match in matches:
                    findings.append({
                        'pattern': pattern,
                        'match': match.group(0)[:100],  # Limit length
                        'position': match.start()
                    })
        
        except Exception as e:
            print(f"[-] String extraction error: {e}")
        
        return findings
    
    def analyze_permissions(self, file_path):
        """
        Check for suspicious file permissions
        
        Args:
            file_path: Path to file
            
        Returns:
            dict: Permission analysis
        """
        result = {'is_suspicious': False, 'details': ''}
        
        try:
            stat_info = os.stat(file_path)
            mode = stat_info.st_mode
            
            # Check for SUID/SGID bits (potential privilege escalation)
            if mode & 0o4000:  # SUID
                result['is_suspicious'] = True
                result['details'] = 'SUID bit set'
            elif mode & 0o2000:  # SGID
                result['is_suspicious'] = True
                result['details'] = 'SGID bit set'
            elif mode & 0o777 == 0o777:  # World writable
                result['is_suspicious'] = True
                result['details'] = 'World writable'
        
        except Exception as e:
            print(f"[-] Permission check error: {e}")
        
        return result


# ==============================================================================
# SCORING AND ANALYSIS MODULE
# ==============================================================================

class ScoringEngine:
    """
    Multi-feature scoring system
    RESEARCH FOCUS: RQ2 - Optimal threshold combinations
    """
    
    def __init__(self):
        self.weights = Config.WEIGHTS
    
    def calculate_score(self, features):
        """
        Calculate weighted threat score
        
        Args:
            features: Dict containing detection features
            
        Returns:
            float: Normalized score (0-100)
        """
        score = 0.0
        
        # Signature match contribution
        sig_count = features.get('signature_matches', 0)
        sig_score = min(sig_count / 3.0, 1.0)  # Normalize: 3+ matches = max
        score += sig_score * self.weights['signature_match']
        
        # Entropy contribution
        entropy = features.get('entropy', 0)
        arch = features.get('architecture', 'unknown')
        threshold = Config.ENTROPY_THRESHOLDS[arch]
        
        if entropy > threshold:
            entropy_score = min((entropy - threshold) / 2.0, 1.0)  # Normalize excess
            score += entropy_score * self.weights['entropy_score']
        
        # Suspicious strings contribution
        string_count = features.get('suspicious_strings', 0)
        string_score = min(string_count / 5.0, 1.0)  # Normalize: 5+ = max
        score += string_score * self.weights['suspicious_strings']
        
        # Permission anomaly contribution
        if features.get('permission_anomaly', False):
            score += self.weights['permission_anomaly']
        
        # Convert to 0-100 scale
        return score * 100
    
    def classify_severity(self, score):
        """
        Classify threat level based on score
        
        Args:
            score: Calculated threat score (0-100)
            
        Returns:
            str: Severity level
        """
        if score >= 75:
            return "CRITICAL"
        elif score >= 50:
            return "HIGH"
        elif score >= 25:
            return "MEDIUM"
        else:
            return "LOW"


# ==============================================================================
# MAIN DETECTION ORCHESTRATOR
# ==============================================================================

class BackdoorDetector:
    """
    Main orchestrator for the detection pipeline
    """
    
    def __init__(self, output_dir="results"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        
        # Initialize modules
        self.preprocessor = PreprocessingModule(self.output_dir / "preprocessing")
        self.signature_detector = SignatureDetector()
        self.feature_extractor = FeatureExtractor()
        self.scoring_engine = ScoringEngine()
        
        # Results storage
        self.results = []
        self.research_data = {
            'entropy_distribution': [],
            'architecture_stats': defaultdict(int),
            'decoding_effectiveness': defaultdict(int)
        }
    
    def analyze_firmware(self, firmware_path):
        """
        Complete analysis pipeline for firmware
        
        Args:
            firmware_path: Path to firmware image
            
        Returns:
            dict: Analysis results
        """
        print(f"\n{'='*70}")
        print(f"FIRMWARE ANALYSIS STARTED: {firmware_path}")
        print(f"{'='*70}\n")
        
        # Step 1: Unpack firmware
        extract_dir = self.preprocessor.unpack_firmware(firmware_path)
        if not extract_dir:
            return {'error': 'Failed to unpack firmware'}
        
        # Step 2: Scan all extracted files
        target_files = []
        for ext in Config.TARGET_EXTENSIONS:
            target_files.extend(extract_dir.rglob(f"*{ext}"))
        
        # Also scan all files in extracted directories
        for root, dirs, files in os.walk(extract_dir):
            for file in files:
                file_path = Path(root) / file
                if file_path not in target_files:
                    target_files.append(file_path)
        
        print(f"[*] Found {len(target_files)} files to analyze\n")
        
        # Step 3: Analyze each file
        for file_path in target_files:
            self._analyze_single_file(file_path)
        
        # Step 4: Generate report
        report = self._generate_report()
        
        return report
    
    def _analyze_single_file(self, file_path):
        """
        Analyze a single file through complete pipeline
        
        Args:
            file_path: Path to file
        """
        file_name = file_path.name
        
        # Check whitelist - skip known legitimate files
        if file_name in Config.WHITELIST_FILENAMES:
            return
        
        # Check if file extension should skip entropy
        skip_entropy = any(file_name.endswith(ext) for ext in Config.SKIP_ENTROPY_EXTENSIONS)
        
        print(f"[*] Analyzing: {file_name}")
        
        # Preprocessing and entropy analysis
        preprocess_result = self.preprocessor.analyze_file_preprocessing(file_path)
        
        # Skip entropy-based detection for known compressed/image formats
        if skip_entropy:
            preprocess_result['is_suspicious'] = False
            preprocess_result['original_entropy'] = 0  # Don't count in metrics
        
        # Collect research data
        self.research_data['entropy_distribution'].append({
            'file': file_path.name,
            'architecture': preprocess_result['architecture'],
            'entropy': preprocess_result['original_entropy']
        })
        self.research_data['architecture_stats'][preprocess_result['architecture']] += 1
        
        # Read file data
        try:
            with open(file_path, 'rb') as f:
                file_data = f.read()
        except:
            return
        
        # Signature detection on original data
        sig_matches = self.signature_detector.scan_data(file_data, file_path.name)
        
        # Signature detection on decoded variants (RESEARCH: decoding effectiveness)
        decoded_matches = []
        for sample in self.preprocessor.decoded_samples:
            if sample['path'] == file_path:
                for variant_name, variant_data in sample['variants'].items():
                    if variant_data and variant_name not in ['entropy_metrics', 'embedded_base64']:
                        decoded_sigs = self.signature_detector.scan_data(
                            variant_data, 
                            f"{file_path.name}_{variant_name}"
                        )
                        if decoded_sigs:
                            decoded_matches.extend(decoded_sigs)
                            self.research_data['decoding_effectiveness'][variant_name] += len(decoded_sigs)
                
                # Check embedded Base64 findings (CRITICAL for obfuscation detection)
                embedded = sample['variants'].get('embedded_base64')
                if embedded:
                    for item in embedded:
                        decoded_data = item.get('decoded', b'')
                        if decoded_data:
                            embedded_sigs = self.signature_detector.scan_data(
                                decoded_data,
                                f"{file_path.name}_embedded_base64"
                            )
                            if embedded_sigs:
                                decoded_matches.extend(embedded_sigs)
                                self.research_data['decoding_effectiveness']['embedded_base64'] += len(embedded_sigs)
                                print(f"  [!!] OBFUSCATED PAYLOAD FOUND in embedded Base64!")
        
        all_matches = sig_matches + decoded_matches
        
        # Feature extraction
        suspicious_strings = self.feature_extractor.extract_suspicious_strings(file_data)
        permission_analysis = self.feature_extractor.analyze_permissions(file_path)
        
        # Compile features for scoring
        features = {
            'signature_matches': len(all_matches),
            'entropy': preprocess_result['original_entropy'],
            'architecture': preprocess_result['architecture'],
            'suspicious_strings': len(suspicious_strings),
            'permission_anomaly': permission_analysis['is_suspicious']
        }
        
        # Calculate threat score
        threat_score = self.scoring_engine.calculate_score(features)
        severity = self.scoring_engine.classify_severity(threat_score)
        
        # Store result if significant (raised threshold to reduce noise)
        if threat_score > 25 or len(all_matches) > 0:
            result = {
                'file': str(file_path),
                'file_name': file_path.name,
                'threat_score': round(threat_score, 2),
                'severity': severity,
                'preprocessing': preprocess_result,
                'signature_matches': all_matches,
                'suspicious_strings': suspicious_strings[:10],  # Limit output
                'permission_issues': permission_analysis,
                'timestamp': datetime.now().isoformat()
            }
            
            self.results.append(result)
            
            print(f"  [!] THREAT DETECTED - Score: {threat_score:.2f} ({severity})")
            if all_matches:
                print(f"      Signature matches: {len(all_matches)}")
    
    def _generate_report(self):
        """
        Generate comprehensive detection report
        
        Returns:
            dict: Complete analysis report
        """
        # Sort results by threat score
        sorted_results = sorted(
            self.results, 
            key=lambda x: x['threat_score'], 
            reverse=True
        )
        
        # Calculate statistics
        total_files = len(self.research_data['entropy_distribution'])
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
                'avg_entropy_by_arch': self._calculate_avg_entropy_by_arch(),
                'decoding_effectiveness': dict(self.research_data['decoding_effectiveness'])
            },
            'detections': sorted_results,
            'timestamp': datetime.now().isoformat()
        }
        
        # Save report to file
        report_file = self.output_dir / f"detection_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(report_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        print(f"\n[+] Report saved: {report_file}")
        
        return report
    
    def _calculate_avg_entropy_by_arch(self):
        """Calculate average entropy per architecture for research analysis"""
        arch_entropy = defaultdict(list)
        
        for entry in self.research_data['entropy_distribution']:
            arch_entropy[entry['architecture']].append(entry['entropy'])
        
        return {
            arch: round(sum(values) / len(values), 2) 
            for arch, values in arch_entropy.items()
        }
    
    def print_summary(self, report):
        """Print human-readable summary"""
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
        
        print(f"\nRESEARCH METRICS:")
        print(f"Architecture Distribution: {report['research_metrics']['architecture_distribution']}")
        print(f"Average Entropy by Architecture: {report['research_metrics']['avg_entropy_by_arch']}")
        print(f"Decoding Effectiveness: {report['research_metrics']['decoding_effectiveness']}")
        
        if report['detections']:
            print(f"\nTOP 5 THREATS:")
            for i, detection in enumerate(report['detections'][:5], 1):
                print(f"{i}. {detection['file_name']} - Score: {detection['threat_score']} ({detection['severity']})")


# ==============================================================================
# COMMAND-LINE INTERFACE
# ==============================================================================

def main():
    """Main entry point"""
    print("""
    ╔═══════════════════════════════════════════════════════════════╗
    ║  IoT Firmware Static Backdoor Detection Module               ║
    ║  Research Project: 25-26J-054                                ║
    ║  Component 2: Static Signature Detection                     ║
    ╚═══════════════════════════════════════════════════════════════╝
    """)
    
    if len(sys.argv) < 2:
        print("Usage: python3 backdoor_detector.py <firmware_image_path>")
        print("\nExample:")
        print("  python3 backdoor_detector.py firmware.bin")
        sys.exit(1)
    
    firmware_path = sys.argv[1]
    
    if not os.path.exists(firmware_path):
        print(f"[-] Error: Firmware file not found: {firmware_path}")
        sys.exit(1)
    
    # Initialize detector
    detector = BackdoorDetector()
    
    # Run analysis
    report = detector.analyze_firmware(firmware_path)
    
    # Print summary
    if 'error' not in report:
        detector.print_summary(report)
    else:
        print(f"[-] Analysis failed: {report['error']}")


if __name__ == "__main__":
    main()
