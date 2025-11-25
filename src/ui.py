"""
CryptoVulnerabilityScanner - Modern Sleek UI
"""
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext
import os
from scanner import CryptoVulnerabilityScanner, Vulnerability


class CryptoVulnerabilityScannerUI:
    """Modern sleek UI for CryptoVulnerabilityScanner"""
    
    def __init__(self, root):
        self.root = root
        self.root.title("CryptoVulnerabilityScanner")
        self.root.geometry("1200x800")
        self.root.configure(bg='#0d1117')
        
        # Modern color scheme
        self.colors = {
            'bg': '#0d1117',
            'card': '#161b22',
            'card_border': '#30363d',
            'primary': '#58a6ff',
            'success': '#3fb950',
            'warning': '#d29922',
            'danger': '#f85149',
            'text': '#c9d1d9',
            'text_muted': '#8b949e',
            'accent': '#1f6feb'
        }
        
        self.scanner = CryptoVulnerabilityScanner()
        self.current_file_path = None
        self.vulnerabilities = []
        
        self._setup_ui()
    
    def _setup_ui(self):
        """Setup the modern UI components"""
        # Main container with padding
        main_container = tk.Frame(self.root, bg=self.colors['bg'])
        main_container.pack(fill=tk.BOTH, expand=True, padx=30, pady=30)
        
        # Header section
        header_frame = tk.Frame(main_container, bg=self.colors['bg'])
        header_frame.pack(fill=tk.X, pady=(0, 30))
        
        # Title with modern styling
        title_frame = tk.Frame(header_frame, bg=self.colors['bg'])
        title_frame.pack(fill=tk.X)
        
        title_label = tk.Label(
            title_frame,
            text="CryptoVulnerabilityScanner",
            font=('Segoe UI', 32, 'bold'),
            fg=self.colors['primary'],
            bg=self.colors['bg']
        )
        title_label.pack(anchor='w')
        
        subtitle_label = tk.Label(
            title_frame,
            text="Advanced Cryptographic Failure Detection System",
            font=('Segoe UI', 12),
            fg=self.colors['text_muted'],
            bg=self.colors['bg']
        )
        subtitle_label.pack(anchor='w', pady=(5, 0))
        
        # File upload card - modern design
        upload_card = tk.Frame(
            main_container,
            bg=self.colors['card'],
            relief=tk.FLAT,
            bd=0,
            highlightbackground=self.colors['card_border'],
            highlightthickness=1
        )
        upload_card.pack(fill=tk.X, pady=(0, 20))
        
        # Card content
        card_content = tk.Frame(upload_card, bg=self.colors['card'], padx=25, pady=20)
        card_content.pack(fill=tk.BOTH, expand=True)
        
        # File info section
        file_info_frame = tk.Frame(card_content, bg=self.colors['card'])
        file_info_frame.pack(fill=tk.X, pady=(0, 15))
        
        file_label_title = tk.Label(
            file_info_frame,
            text="Selected File:",
            font=('Segoe UI', 10, 'bold'),
            fg=self.colors['text_muted'],
            bg=self.colors['card']
        )
        file_label_title.pack(side=tk.LEFT)
        
        self.file_label = tk.Label(
            file_info_frame,
            text="No file selected",
            font=('Segoe UI', 10),
            fg=self.colors['text'],
            bg=self.colors['card'],
            anchor='w'
        )
        self.file_label.pack(side=tk.LEFT, padx=(10, 0), fill=tk.X, expand=True)
        
        # Button container
        button_frame = tk.Frame(card_content, bg=self.colors['card'])
        button_frame.pack(fill=tk.X)
        
        # Modern upload button
        upload_btn = tk.Button(
            button_frame,
            text="📁 Choose File",
            font=('Segoe UI', 11, 'bold'),
            bg=self.colors['card_border'],
            fg=self.colors['text'],
            activebackground=self.colors['accent'],
            activeforeground='#ffffff',
            relief=tk.FLAT,
            padx=25,
            pady=12,
            command=self._upload_file,
            cursor='hand2',
            bd=0
        )
        upload_btn.pack(side=tk.LEFT, padx=(0, 10))
        
        # Modern scan button with accent color
        scan_btn = tk.Button(
            button_frame,
            text="🔍 Scan File",
            font=('Segoe UI', 11, 'bold'),
            bg=self.colors['primary'],
            fg='#ffffff',
            activebackground=self.colors['accent'],
            activeforeground='#ffffff',
            relief=tk.FLAT,
            padx=35,
            pady=12,
            command=self._scan_file,
            cursor='hand2',
            bd=0
        )
        scan_btn.pack(side=tk.LEFT)
        
        # Results card
        results_card = tk.Frame(
            main_container,
            bg=self.colors['card'],
            relief=tk.FLAT,
            bd=0,
            highlightbackground=self.colors['card_border'],
            highlightthickness=1
        )
        results_card.pack(fill=tk.BOTH, expand=True)
        
        # Results header
        results_header = tk.Frame(results_card, bg=self.colors['card'], padx=25, pady=20)
        results_header.pack(fill=tk.X)
        
        self.status_label = tk.Label(
            results_header,
            text="Ready to scan...",
            font=('Segoe UI', 14, 'bold'),
            fg=self.colors['text'],
            bg=self.colors['card']
        )
        self.status_label.pack(side=tk.LEFT)
        
        # Summary label
        self.summary_label = tk.Label(
            results_header,
            text="",
            font=('Segoe UI', 11),
            fg=self.colors['text_muted'],
            bg=self.colors['card']
        )
        self.summary_label.pack(side=tk.RIGHT)
        
        # Results text area with modern styling
        text_container = tk.Frame(results_card, bg=self.colors['card'])
        text_container.pack(fill=tk.BOTH, expand=True, padx=25, pady=(0, 20))
        
        self.results_text = scrolledtext.ScrolledText(
            text_container,
            font=('Consolas', 10),
            bg='#0d1117',
            fg=self.colors['text'],
            insertbackground=self.colors['primary'],
            selectbackground=self.colors['accent'],
            selectforeground='#ffffff',
            relief=tk.FLAT,
            wrap=tk.WORD,
            bd=0,
            padx=15,
            pady=15
        )
        self.results_text.pack(fill=tk.BOTH, expand=True)
        
        # Download button
        download_frame = tk.Frame(results_card, bg=self.colors['card'])
        download_frame.pack(fill=tk.X, padx=25, pady=(0, 20))
        
        self.download_btn = tk.Button(
            download_frame,
            text="📥 Download JSON Report",
            font=('Segoe UI', 10, 'bold'),
            bg=self.colors['card_border'],
            fg=self.colors['text'],
            activebackground=self.colors['accent'],
            activeforeground='#ffffff',
            relief=tk.FLAT,
            padx=20,
            pady=10,
            command=self._download_report,
            cursor='hand2',
            state=tk.DISABLED,
            bd=0
        )
        self.download_btn.pack(anchor='e')
    
    def _upload_file(self):
        """Handle file upload"""
        file_path = filedialog.askopenfilename(
            title="Select file to scan",
            filetypes=[("All files", "*.*"), ("Text files", "*.txt"), ("Python files", "*.py"), ("JavaScript files", "*.js")]
        )
        
        if file_path:
            self.current_file_path = file_path
            filename = os.path.basename(file_path)
            self.file_label.config(text=f"{filename}", fg=self.colors['success'])
            self.results_text.delete(1.0, tk.END)
            self.status_label.config(text="File loaded. Ready to scan.", fg=self.colors['text'])
            self.summary_label.config(text="")
            self.download_btn.config(state=tk.DISABLED)
    
    def _scan_file(self):
        """Scan the selected file for vulnerabilities"""
        if not self.current_file_path:
            messagebox.showwarning("No File", "Please select a file first.")
            return
        
        try:
            self.results_text.delete(1.0, tk.END)
            self.status_label.config(text="Scanning...", fg=self.colors['primary'])
            self.root.update()
            
            # Scan the file
            self.vulnerabilities = self.scanner.scan_file(self.current_file_path)
            self._update_summary()
            
            # Display results
            if self.scanner.is_safe():
                self._show_safe_screen()
            else:
                self._show_unsafe_screen()
            
            self.download_btn.config(state=tk.NORMAL)
        
        except Exception as e:
            messagebox.showerror("Error", f"Error scanning file:\n{str(e)}")
            self.status_label.config(text="Scan failed", fg=self.colors['danger'])
    
    def _show_safe_screen(self):
        """Display safe screen"""
        self.status_label.config(text="✅ File is Safe", fg=self.colors['success'])
        
        safe_message = """
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║              ✅ FILE IS CRYPTOGRAPHICALLY SAFE              ║
║                                                              ║
║  No cryptographic weaknesses were detected.                 ║
║                                                              ║
║  The file does not contain:                                 ║
║  • Weak hash algorithms (MD5, SHA1)                         ║
║  • Deprecated encryption (DES, 3DES)                        ║
║  • Hardcoded keys or passwords                              ║
║  • Plaintext sensitive data                                 ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
        """
        
        self.results_text.delete(1.0, tk.END)
        self.results_text.insert(1.0, safe_message)
        self.results_text.tag_add("safe", "1.0", tk.END)
        self.results_text.tag_config("safe", foreground=self.colors['success'])
    
    def _show_unsafe_screen(self):
        """Display unsafe screen with vulnerabilities"""
        self.status_label.config(
            text=f"⚠️ {len(self.vulnerabilities)} Weakness(es) Detected",
            fg=self.colors['danger']
        )
        
        report_text = f"""
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║          ⚠️  CRYPTOGRAPHIC VULNERABILITIES FOUND            ║
║                                                              ║
║  Total Vulnerabilities: {len(self.vulnerabilities)}                                    ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝

"""
        
        report_text += "Detected weaknesses:\n\n"
        
        # Display each vulnerability
        for i, vuln in enumerate(self.vulnerabilities, 1):
            report_text += f"""
[{i}] {vuln.name}
    Line: {vuln.line_number}
    Code: {vuln.code_snippet}
    
    Explanation:
    {vuln.explanation}
    
    Suggested Fix:
    {vuln.suggested_fix}
    
    {'─'*60}
"""
        
        self.results_text.delete(1.0, tk.END)
        self.results_text.insert(1.0, report_text)
        
        # Color code vulnerability numbers
        for i in range(1, len(self.vulnerabilities) + 1):
            start = f"1.0+{report_text.find(f'[{i}]')}c"
            end = f"{start}+{len(f'[{i}]')}c"
            self.results_text.tag_add(f"vuln_{i}", start, end)
            self.results_text.tag_config(f"vuln_{i}", foreground=self.colors['danger'])
    
    def _download_report(self):
        """Download JSON report"""
        if not self.vulnerabilities and not self.scanner.is_safe():
            messagebox.showwarning("No Report", "Please scan a file first.")
            return
        
        save_path = filedialog.asksaveasfilename(
            title="Save JSON Report",
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")]
        )
        
        if save_path:
            try:
                report_json = self.scanner.generate_json_report(self.current_file_path)
                with open(save_path, 'w') as f:
                    f.write(report_json)
                messagebox.showinfo("Success", f"Report saved to:\n{save_path}")
            except Exception as e:
                messagebox.showerror("Error", f"Error saving report:\n{str(e)}")
    
    def _update_summary(self):
        """Update summary label after scans"""
        total = len(self.vulnerabilities)
        if total == 0:
            text = "No issues found"
            color = self.colors['success']
        else:
            plural = "s" if total != 1 else ""
            text = f"{total} issue{plural} found"
            color = self.colors['warning'] if total < 5 else self.colors['danger']

        if hasattr(self, 'summary_label'):
            self.summary_label.config(text=text, fg=color)


def main():
    """Main entry point"""
    root = tk.Tk()
    app = CryptoVulnerabilityScannerUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
