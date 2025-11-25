"""
Quick test script for the scanner
"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from scanner import CryptoVulnerabilityScanner

def test_scanner():
    """Test the scanner with sample files"""
    scanner = CryptoVulnerabilityScanner()
    
    # Test vulnerable file
    print("Testing sample_vulnerable.txt...")
    vulns = scanner.scan_file('uploads/sample_vulnerable.txt')
    print(f"Found {len(vulns)} vulnerabilities")
    for v in vulns:
        print(f"  - {v.name} (Line {v.line_number}, {v.severity})")
    
    print("\n" + "="*60 + "\n")
    
    # Test safe file
    print("Testing sample_safe.txt...")
    scanner2 = CryptoVulnerabilityScanner()
    vulns2 = scanner2.scan_file('uploads/sample_safe.txt')
    print(f"Found {len(vulns2)} vulnerabilities")
    if scanner2.is_safe():
        print("[SAFE] File is SAFE")
    else:
        for v in vulns2:
            print(f"  - {v.name} (Line {v.line_number}, {v.severity})")

if __name__ == "__main__":
    test_scanner()

