# 🔐 CryptoVulnerabilityScanner

A Python application that detects **OWASP A04 – Cryptographic Failures** in any file. Built with a modern dark-themed UI featuring crypto visuals.

## 🎯 Features

- **Comprehensive Scanning**: Detects multiple types of cryptographic vulnerabilities
- **Modern UI**: Dark mode interface with neon green/blue highlights
- **Detailed Reports**: JSON export with vulnerability details
- **Real-time Results**: Instant feedback on file safety

## 🔍 Detected Vulnerabilities

The scanner detects the following OWASP A04 violations:

1. **MD5 Hash Usage** (HIGH)
2. **SHA1 Hash Usage** (HIGH)
3. **DES Algorithm Usage** (CRITICAL)
4. **3DES Algorithm Usage** (HIGH)
5. **Hardcoded Encryption Keys** (16/24/32 chars) (CRITICAL)
6. **Hardcoded Passwords** (CRITICAL)
7. **Plaintext Sensitive Values** (password=, secret=, key=) (HIGH)
8. **Base64 Strings** (Potential Encryption Misuse) (MEDIUM)

## 📁 Project Structure

```
crptography/
├── main.py                 # Main entry point
├── src/
│   ├── __init__.py
│   ├── scanner.py          # Vulnerability scanning engine
│   └── ui.py               # Tkinter UI
├── uploads/
│   ├── sample_vulnerable.txt
│   └── sample_safe.txt
└── README.md
```

## 🚀 Usage

### Running the Application

```bash
python main.py
```

### Using the UI

1. **Upload a File**: Click "📁 Upload File" to select a file to scan
2. **Scan**: Click "🔍 Scan for Crypto Vulnerabilities" to analyze the file
3. **View Results**: 
   - Green "SAFE" screen if no vulnerabilities found
   - Red "UNSAFE" screen with detailed vulnerability list if issues found
4. **Download Report**: Click "📥 Download JSON Report" to save a detailed JSON report

## 📘 Complete Instructions (for project reports)

1. **Prepare the environment**
   - Install Python 3.6+ (`python --version` to verify)
   - No extra dependencies are required; Tkinter ships with standard Python
   - Keep the repo structure intact so the bundled sample files remain in `uploads/`

2. **Launch the scanner**
   - Open a terminal in `crptography/`
   - Run `python main.py` (this launches the modern desktop UI)
   - Keep the window open while scanning multiple files

3. **Run a scan**
   - Click `📁 Choose File` and point to any file on disk (code, config, text, etc.)
   - Press `🔍 Scan File` to start analysis
   - The left status label shows progress, while the right summary shows `No issues found` or the number of weaknesses

4. **Interpret results**
   - Green banner + ASCII panel = file considered SAFE
   - Red banner + detailed list = vulnerabilities found
   - Each entry contains: vulnerability name, offending line number, offending code snippet, explanation, and remediation guidance
   - Internal severities (CRITICAL/HIGH/MEDIUM) are kept in the JSON report even if the UI hides them

5. **Generate evidence for your report**
   - Click `📥 Download JSON Report`
   - Attach the JSON output to your security report or import it into other tooling
   - The report contains: file path, timestamp, total issues, severity breakdown, and a serialized list of every finding

6. **Validate with reference files (recommended for audits)**
   - `uploads/sample_vulnerable.txt`: confirms that weak hashes, DES/3DES, and hardcoded secrets are detected
   - `uploads/sample_credentials.txt`: demonstrates detection of unnamed passwords/keys embedded in strings
   - `uploads/sample_safe.txt` & `uploads/sample_notes.txt`: confirm the SAFE state baseline

7. **Customize detection logic (if documenting enhancements)**
   - Edit regex patterns inside `src/scanner.py` (see `_initialize_patterns`)
   - Add or tweak vulnerability definitions, rerun `python main.py`, and re-test

8. **Document findings**
   - Include screenshots of SAFE/UNSAFE panels if needed
   - Reference the JSON report for precise line numbers and remediation text
   - Mention limitations: regex-based scanner, no binary parsing, no dependency SBOM

### Testing with Sample Files

The project includes ready-made sample files:

- `uploads/sample_vulnerable.txt` – Many OWASP A04 violations
- `uploads/sample_credentials.txt` – Legacy config with weak hashes, hardcoded secrets
- `uploads/sample_safe.txt` – Clean reference file
- `uploads/sample_notes.txt` – Additional safe content for testing

## 📊 Report Format

The JSON report includes:

- File scanned
- Scan timestamp
- Total vulnerability count
- Severity breakdown
- Detailed vulnerability information:
  - Name
  - Line number
  - Severity
  - Explanation
  - Suggested fix
  - Code snippet

## 🛠️ Requirements

- Python 3.6+
- tkinter (usually included with Python)

## 📝 Example Output

### Safe File
```
✅ SAFE - No Cryptographic Vulnerabilities Detected
```

### Unsafe File
```
⚠️ UNSAFE - 5 Vulnerability(ies) Detected

[1] MD5 Hash Usage
    Severity: HIGH
    Line: 1
    ...
```

## 🔒 Security Note

This tool is designed to help identify cryptographic vulnerabilities in code. Always review findings carefully and implement fixes according to security best practices.

## 📄 License

This project is provided as-is for educational and security assessment purposes.

