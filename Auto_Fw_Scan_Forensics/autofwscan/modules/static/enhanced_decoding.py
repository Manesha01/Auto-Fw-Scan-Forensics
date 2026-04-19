"""
Enhanced Obfuscation Detection Module
Add this to your backdoor_detector.py to improve obfuscation detection

RESEARCH FOCUS: RQ1 - Effectiveness of multi-layer preprocessing
"""

import base64
import gzip
import zlib
import binascii
import re

class EnhancedDecoder:
    """
    Enhanced decoder with multiple obfuscation detection techniques
    For Research Question 1: Multi-layer preprocessing effectiveness
    """
    
    def __init__(self):
        # Common XOR keys used in malware
        self.xor_keys = [
            0xFF, 0xAA, 0x55, 0x42, 0x13, 0x37,
            0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE
        ]
        
        # Track decoding statistics for research
        self.stats = {
            'base64_decoded': 0,
            'hex_decoded': 0,
            'xor_decoded': 0,
            'gzip_decoded': 0,
            'zlib_decoded': 0,
            'rot13_decoded': 0,
            'url_decoded': 0
        }
    
    def decode_all(self, data):
        """
        Apply all decoding methods and return variants
        
        Args:
            data: Raw bytes to decode
            
        Returns:
            dict: All decoded variants with entropy metrics
        """
        variants = {
            'original': data,
            'base64': None,
            'hex': None,
            'xor': {},
            'gzip': None,
            'zlib': None,
            'rot13': None,
            'url': None,
            'nested': None  # For multi-layer encoding
        }
        
        # 1. Base64 Decoding
        variants['base64'] = self._try_base64(data)
        
        # 2. Hex Decoding
        variants['hex'] = self._try_hex(data)
        
        # 3. XOR with multiple keys
        variants['xor'] = self._try_xor_all_keys(data)
        
        # 4. Gzip Decompression
        variants['gzip'] = self._try_gzip(data)
        
        # 5. Zlib Decompression
        variants['zlib'] = self._try_zlib(data)
        
        # 6. ROT13 (for text-based obfuscation)
        variants['rot13'] = self._try_rot13(data)
        
        # 7. URL Decoding
        variants['url'] = self._try_url_decode(data)
        
        # 8. Nested decoding (Base64 inside XOR, etc.)
        variants['nested'] = self._try_nested_decoding(data)
        
        # Extract embedded Base64 strings from scripts
        variants['embedded_base64'] = self._extract_embedded_base64(data)
        
        return variants
    
    def _try_base64(self, data):
        """Attempt Base64 decoding"""
        try:
            # Try standard Base64
            decoded = base64.b64decode(data, validate=True)
            if self._looks_meaningful(decoded):
                self.stats['base64_decoded'] += 1
                return decoded
        except:
            pass
        
        # Try URL-safe Base64
        try:
            decoded = base64.urlsafe_b64decode(data)
            if self._looks_meaningful(decoded):
                self.stats['base64_decoded'] += 1
                return decoded
        except:
            pass
        
        return None
    
    def _try_hex(self, data):
        """Attempt hex decoding"""
        try:
            # Remove common hex prefixes
            text = data.decode('utf-8', errors='ignore')
            text = text.replace('0x', '').replace('\\x', '')
            text = re.sub(r'[^0-9a-fA-F]', '', text)
            
            if len(text) >= 10 and len(text) % 2 == 0:
                decoded = binascii.unhexlify(text)
                if self._looks_meaningful(decoded):
                    self.stats['hex_decoded'] += 1
                    return decoded
        except:
            pass
        return None
    
    def _try_xor_all_keys(self, data):
        """Try XOR with multiple keys"""
        results = {}
        
        for key in self.xor_keys:
            decoded = bytes([b ^ key for b in data])
            
            # Check if result looks meaningful
            if self._looks_meaningful(decoded):
                results[f'xor_0x{key:02X}'] = decoded
                self.stats['xor_decoded'] += 1
        
        # Try multi-byte XOR keys
        multi_keys = [b'KEY', b'PASS', b'1234', b'DEAD']
        for key in multi_keys:
            decoded = self._xor_with_key(data, key)
            if self._looks_meaningful(decoded):
                results[f'xor_{key.decode()}'] = decoded
                self.stats['xor_decoded'] += 1
        
        return results if results else None
    
    def _xor_with_key(self, data, key):
        """XOR data with a repeating key"""
        return bytes([data[i] ^ key[i % len(key)] for i in range(len(data))])
    
    def _try_gzip(self, data):
        """Attempt gzip decompression"""
        try:
            # Check for gzip magic bytes
            if data[:2] == b'\x1f\x8b':
                decoded = gzip.decompress(data)
                self.stats['gzip_decoded'] += 1
                return decoded
        except:
            pass
        return None
    
    def _try_zlib(self, data):
        """Attempt zlib decompression"""
        try:
            decoded = zlib.decompress(data)
            self.stats['zlib_decoded'] += 1
            return decoded
        except:
            pass
        
        # Try with different window sizes
        for wbits in [15, -15, 31, 47]:
            try:
                decoded = zlib.decompress(data, wbits)
                self.stats['zlib_decoded'] += 1
                return decoded
            except:
                pass
        return None
    
    def _try_rot13(self, data):
        """Attempt ROT13 decoding (common in scripts)"""
        try:
            import codecs
            text = data.decode('utf-8', errors='ignore')
            decoded = codecs.decode(text, 'rot13')
            
            # Check if ROT13 reveals suspicious patterns
            suspicious = ['password', 'backdoor', 'shell', 'exec', 'system']
            if any(s in decoded.lower() for s in suspicious):
                self.stats['rot13_decoded'] += 1
                return decoded.encode()
        except:
            pass
        return None
    
    def _try_url_decode(self, data):
        """Attempt URL decoding"""
        try:
            from urllib.parse import unquote_to_bytes
            text = data.decode('utf-8', errors='ignore')
            
            if '%' in text:
                decoded = unquote_to_bytes(text)
                if decoded != data and self._looks_meaningful(decoded):
                    self.stats['url_decoded'] += 1
                    return decoded
        except:
            pass
        return None
    
    def _try_nested_decoding(self, data):
        """
        Try nested encoding detection (e.g., Base64 inside XOR)
        RESEARCH: Tests if multi-layer decoding reveals more threats
        """
        results = []
        
        # Try: XOR -> Base64
        for key in self.xor_keys[:3]:  # Limit to top 3 keys
            xor_decoded = bytes([b ^ key for b in data])
            base64_decoded = self._try_base64(xor_decoded)
            if base64_decoded:
                results.append({
                    'method': f'xor_0x{key:02X}->base64',
                    'data': base64_decoded
                })
        
        # Try: Base64 -> XOR
        base64_decoded = self._try_base64(data)
        if base64_decoded:
            for key in self.xor_keys[:3]:
                xor_decoded = bytes([b ^ key for b in base64_decoded])
                if self._looks_meaningful(xor_decoded):
                    results.append({
                        'method': f'base64->xor_0x{key:02X}',
                        'data': xor_decoded
                    })
        
        return results if results else None
    
    def _extract_embedded_base64(self, data):
        """
        Extract and decode Base64 strings embedded in scripts
        CRITICAL: Many backdoors hide payloads as Base64 variables
        """
        results = []
        
        try:
            text = data.decode('utf-8', errors='ignore')
            
            # Pattern: Variable assignment with Base64
            # e.g., PAYLOAD="SGVsbG8gV29ybGQ="
            patterns = [
                r'["\']([A-Za-z0-9+/]{20,}={0,2})["\']',  # Quoted Base64
                r'echo\s+["\']?([A-Za-z0-9+/]{20,}={0,2})["\']?\s*\|',  # echo pipe
                r'base64\s+-d\s*<<<\s*["\']?([A-Za-z0-9+/]{20,}={0,2})',  # bash base64
            ]
            
            for pattern in patterns:
                matches = re.findall(pattern, text)
                for match in matches:
                    try:
                        decoded = base64.b64decode(match)
                        if self._looks_meaningful(decoded):
                            results.append({
                                'encoded': match[:50] + '...',
                                'decoded': decoded[:200]
                            })
                    except:
                        pass
        except:
            pass
        
        return results if results else None
    
    def _looks_meaningful(self, data):
        """
        Check if decoded data looks like meaningful content
        (not random bytes)
        """
        if not data or len(data) < 10:
            return False
        
        # Check printable character ratio
        printable = sum(32 <= b < 127 for b in data[:200])
        ratio = printable / min(len(data), 200)
        
        # If >50% printable, likely meaningful
        if ratio > 0.5:
            return True
        
        # Check for ELF header (binary)
        if data[:4] == b'\x7fELF':
            return True
        
        # Check for shell script
        if data[:2] in [b'#!', b'PK']:  # Shebang or ZIP
            return True
        
        return False
    
    def get_research_stats(self):
        """Return decoding statistics for research analysis"""
        return self.stats


# Example usage and integration
def integrate_enhanced_decoder():
    """
    To use in your main tool, replace the multi_layer_decode method:
    
    1. Add at top of backdoor_detector.py:
       from enhanced_decoding import EnhancedDecoder
    
    2. In PreprocessingModule.__init__(), add:
       self.decoder = EnhancedDecoder()
    
    3. Replace multi_layer_decode() call with:
       decoded = self.decoder.decode_all(original_data)
    
    4. In report generation, add:
       'decoding_stats': self.decoder.get_research_stats()
    """
    pass


# Test function
if __name__ == "__main__":
    decoder = EnhancedDecoder()
    
    # Test data with embedded Base64 backdoor
    test_script = b'''#!/bin/sh
# Innocent looking script
PAYLOAD="bmMgLWUgL2Jpbi9zaCAxOTIuMTY4LjEuMTAwIDQ0NDQ="
echo $PAYLOAD | base64 -d | sh
'''
    
    results = decoder.decode_all(test_script)
    
    print("=== Decoding Results ===")
    for method, data in results.items():
        if data:
            print(f"\n{method}:")
            if isinstance(data, bytes):
                print(f"  {data[:100]}")
            elif isinstance(data, dict):
                for k, v in data.items():
                    print(f"  {k}: {v[:50] if v else None}")
            elif isinstance(data, list):
                for item in data:
                    print(f"  {item}")
    
    print("\n=== Research Stats ===")
    print(decoder.get_research_stats())
