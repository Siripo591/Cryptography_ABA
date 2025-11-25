"""
CryptoVulnerabilityScanner - OWASP A04 Cryptographic Failures Detection Engine
"""
import re
import json
from typing import List, Dict, Tuple
from dataclasses import dataclass, asdict


@dataclass
class Vulnerability:
    """Represents a detected cryptographic vulnerability"""
    name: str
    line_number: int
    severity: str
    explanation: str
    suggested_fix: str
    code_snippet: str


class CryptoVulnerabilityScanner:
    """Scans files for OWASP A04 - Cryptographic Failures"""
    
    def __init__(self):
        self.vulnerabilities: List[Vulnerability] = []
        self.patterns = self._initialize_patterns()
    
    def _initialize_patterns(self) -> List[Dict]:
        """Initialize regex patterns for vulnerability detection"""
        return [
            {
                'name': 'MD5 Hash Usage',
                'pattern': r'\bmd5\s*\([^)]*\)|\bMD5\s*\([^)]*\)|["\']md5["\']|["\']MD5["\']',
                'severity': 'HIGH',
                'explanation': 'MD5 is cryptographically broken and vulnerable to collision attacks. It should not be used for security purposes.',
                'suggested_fix': 'Use SHA-256 or SHA-3 for hashing. For password hashing, use bcrypt, argon2, or PBKDF2.'
            },
            {
                'name': 'SHA1 Hash Usage',
                'pattern': r'\bsha1\s*\([^)]*\)|\bSHA1\s*\([^)]*\)|["\']sha1["\']|["\']SHA1["\']',
                'severity': 'HIGH',
                'explanation': 'SHA-1 is cryptographically broken and vulnerable to collision attacks. It should not be used for security purposes.',
                'suggested_fix': 'Use SHA-256 or SHA-3 for hashing. For password hashing, use bcrypt, argon2, or PBKDF2.'
            },
            {
                'name': 'DES Algorithm Usage',
                'pattern': r'\bDES\b|\bdes\b|["\']DES["\']|["\']des["\']|algorithm\s*=\s*["\']DES["\']|algorithm\s*=\s*["\']des["\']',
                'severity': 'CRITICAL',
                'explanation': 'DES has a 56-bit key size which is too small and vulnerable to brute-force attacks.',
                'suggested_fix': 'Use AES-256 with GCM mode for symmetric encryption. Ensure proper key management.'
            },
            {
                'name': '3DES Algorithm Usage',
                'pattern': r'\b3DES\b|\b3des\b|["\']3DES["\']|["\']3des["\']|triple\s*des|triple\s*DES',
                'severity': 'HIGH',
                'explanation': '3DES is deprecated and has security weaknesses. It should not be used in new applications.',
                'suggested_fix': 'Use AES-256 with GCM mode for symmetric encryption. Ensure proper key management.'
            },
            {
                'name': 'Hardcoded Encryption Key (16 chars) - Named Variable',
                'pattern': r'(?:key|encryption_key|secret_key|api_key)\s*=\s*["\']([^"\']{16})["\']',
                'severity': 'CRITICAL',
                'explanation': 'Hardcoded encryption keys expose sensitive data. Keys should be stored securely (environment variables, key management services).',
                'suggested_fix': 'Store keys in environment variables, use a secrets manager (AWS Secrets Manager, HashiCorp Vault), or secure configuration files.'
            },
            {
                'name': 'Hardcoded Encryption Key (24 chars) - Named Variable',
                'pattern': r'(?:key|encryption_key|secret_key|api_key)\s*=\s*["\']([^"\']{24})["\']',
                'severity': 'CRITICAL',
                'explanation': 'Hardcoded encryption keys expose sensitive data. Keys should be stored securely (environment variables, key management services).',
                'suggested_fix': 'Store keys in environment variables, use a secrets manager (AWS Secrets Manager, HashiCorp Vault), or secure configuration files.'
            },
            {
                'name': 'Hardcoded Encryption Key (32 chars) - Named Variable',
                'pattern': r'(?:key|encryption_key|secret_key|api_key)\s*=\s*["\']([^"\']{32})["\']',
                'severity': 'CRITICAL',
                'explanation': 'Hardcoded encryption keys expose sensitive data. Keys should be stored securely (environment variables, key management services).',
                'suggested_fix': 'Store keys in environment variables, use a secrets manager (AWS Secrets Manager, HashiCorp Vault), or secure configuration files.'
            },
            {
                'name': 'Potential Encryption Key (16 chars) - Any Context',
                'pattern': r'["\']([A-Za-z0-9+/=]{16})["\']',
                'severity': 'HIGH',
                'explanation': 'Detected a 16-character string that could be an encryption key. Even if not explicitly named, hardcoded keys are a security risk.',
                'suggested_fix': 'Store keys in environment variables, use a secrets manager, or secure configuration files. Never hardcode encryption keys.'
            },
            {
                'name': 'Potential Encryption Key (24 chars) - Any Context',
                'pattern': r'["\']([A-Za-z0-9+/=]{24})["\']',
                'severity': 'HIGH',
                'explanation': 'Detected a 24-character string that could be an encryption key. Even if not explicitly named, hardcoded keys are a security risk.',
                'suggested_fix': 'Store keys in environment variables, use a secrets manager, or secure configuration files. Never hardcode encryption keys.'
            },
            {
                'name': 'Potential Encryption Key (32 chars) - Any Context',
                'pattern': r'["\']([A-Za-z0-9+/=]{32})["\']',
                'severity': 'HIGH',
                'explanation': 'Detected a 32-character string that could be an encryption key. Even if not explicitly named, hardcoded keys are a security risk.',
                'suggested_fix': 'Store keys in environment variables, use a secrets manager, or secure configuration files. Never hardcode encryption keys.'
            },
            {
                'name': 'Potential Encryption Key (Hex Format)',
                'pattern': r'["\']([0-9a-fA-F]{32,64})["\']',
                'severity': 'HIGH',
                'explanation': 'Detected a hexadecimal string that could be an encryption key. Hex-encoded keys are commonly used but should not be hardcoded.',
                'suggested_fix': 'Store keys in environment variables, use a secrets manager, or secure configuration files. Never hardcode encryption keys.'
            },
            {
                'name': 'Hardcoded Password - Named Variable',
                'pattern': r'(?:password|pwd|passwd)\s*=\s*["\']([^"\']+)["\']',
                'severity': 'CRITICAL',
                'explanation': 'Hardcoded passwords are a severe security risk. Anyone with access to the code can see the password.',
                'suggested_fix': 'Use environment variables, secure vaults, or password managers. Never commit passwords to version control.'
            },
            {
                'name': 'Potential Password String - Any Context',
                'pattern': r'=\s*["\']([A-Za-z0-9!@#$%^&*()_+\-=\[\]{}|;:,.<>?]{10,})["\']',
                'severity': 'HIGH',
                'explanation': 'Detected a string that looks like a password (alphanumeric with special chars, 10+ chars). Even if not explicitly named, hardcoded passwords are a security risk.',
                'suggested_fix': 'Use environment variables, secure vaults, or password managers. Never hardcode passwords in source code.'
            },
            {
                'name': 'Plaintext Password Assignment',
                'pattern': r'password\s*=\s*["\'][^"\']+["\']',
                'severity': 'HIGH',
                'explanation': 'Password stored in plaintext. Passwords should be hashed using secure algorithms.',
                'suggested_fix': 'Hash passwords using bcrypt, argon2, or PBKDF2 before storage. Never store plaintext passwords.'
            },
            {
                'name': 'Plaintext Secret Assignment',
                'pattern': r'secret\s*=\s*["\'][^"\']+["\']',
                'severity': 'HIGH',
                'explanation': 'Secret value stored in plaintext. Secrets should be encrypted or stored in secure vaults.',
                'suggested_fix': 'Store secrets in environment variables or use a secrets manager. Encrypt secrets at rest.'
            },
            {
                'name': 'Plaintext Key Assignment',
                'pattern': r'\bkey\s*=\s*["\'][^"\']+["\']',
                'severity': 'HIGH',
                'explanation': 'Key stored in plaintext. Encryption keys should be stored securely.',
                'suggested_fix': 'Store keys in environment variables, use a secrets manager, or secure configuration files.'
            },
            {
                'name': 'Base64 String (Potential Encryption Misuse)',
                'pattern': r'(?:base64|Base64|BASE64|encoded|encrypted)\s*[:=]\s*["\'][A-Za-z0-9+/]{20,}={0,2}["\']|["\'][A-Za-z0-9+/]{32,}={0,2}["\']',
                'severity': 'MEDIUM',
                'explanation': 'Base64 is encoding, not encryption. Using Base64 for security purposes is a common mistake.',
                'suggested_fix': 'If this is meant to be encrypted, use proper encryption (AES-256-GCM). Base64 should only be used for encoding, not security.'
            }
        ]
    
    def scan_file(self, file_path: str) -> List[Vulnerability]:
        """Scan a file for cryptographic vulnerabilities"""
        self.vulnerabilities = []
        seen_vulnerabilities = set()  # Track to avoid duplicates
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
            
            for line_num, line in enumerate(lines, 1):
                # Skip if it's a comment (basic check)
                stripped_line = line.strip()
                if stripped_line.startswith('//') or stripped_line.startswith('#'):
                    continue
                
                for pattern_info in self.patterns:
                    matches = re.finditer(pattern_info['pattern'], line, re.IGNORECASE)
                    for match in matches:
                        # Create unique identifier to avoid duplicates
                        vuln_id = (line_num, pattern_info['name'], match.start())
                        if vuln_id in seen_vulnerabilities:
                            continue
                        seen_vulnerabilities.add(vuln_id)
                        
                        vulnerability = Vulnerability(
                            name=pattern_info['name'],
                            line_number=line_num,
                            severity=pattern_info['severity'],
                            explanation=pattern_info['explanation'],
                            suggested_fix=pattern_info['suggested_fix'],
                            code_snippet=line.strip()[:100]  # First 100 chars
                        )
                        self.vulnerabilities.append(vulnerability)
            
            return self.vulnerabilities
        
        except Exception as e:
            raise Exception(f"Error scanning file: {str(e)}")
    
    def generate_json_report(self, file_path: str) -> str:
        """Generate a JSON report of detected vulnerabilities"""
        report = {
            'file_scanned': file_path,
            'scan_timestamp': self._get_timestamp(),
            'total_vulnerabilities': len(self.vulnerabilities),
            'severity_breakdown': self._get_severity_breakdown(),
            'vulnerabilities': [asdict(v) for v in self.vulnerabilities]
        }
        return json.dumps(report, indent=2)
    
    def _get_severity_breakdown(self) -> Dict[str, int]:
        """Get count of vulnerabilities by severity"""
        breakdown = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        for vuln in self.vulnerabilities:
            if vuln.severity in breakdown:
                breakdown[vuln.severity] += 1
        return breakdown
    
    def _get_timestamp(self) -> str:
        """Get current timestamp as string"""
        from datetime import datetime
        return datetime.now().isoformat()
    
    def is_safe(self) -> bool:
        """Check if the file is safe (no vulnerabilities)"""
        return len(self.vulnerabilities) == 0

