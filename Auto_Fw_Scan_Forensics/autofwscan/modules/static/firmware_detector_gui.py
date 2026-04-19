#!/usr/bin/env python3
"""
IoT Firmware Backdoor Detector - GUI Application
Professional Interface with PDF Export

Author: Samarasinghe M T H K - IT22346490
Project: 25-26J-054
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import threading
import queue
import os
from pathlib import Path
from datetime import datetime
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, Image
from reportlab.platypus.flowables import HRFlowable
from reportlab.lib.colors import HexColor

# Import your existing detector
from firmware_backdoor_detector import BackdoorDetector


class FirmwareDetectorGUI:
    """Modern GUI for Firmware Backdoor Detection"""
    
    def __init__(self, root):
        self.root = root
        self.root.title("IoT Firmware Backdoor Detection System")
        self.root.geometry("1200x800")
        self.root.minsize(1000, 700)
        
        # Configure style
        self.setup_styles()
        
        # Variables
        self.firmware_path = tk.StringVar()
        self.analysis_running = False
        self.detector = None
        self.report_data = None
        self.log_queue = queue.Queue()
        
        # Build UI
        self.create_header()
        self.create_main_content()
        self.create_status_bar()
        
        # Start log queue processor
        self.process_log_queue()
    
    def setup_styles(self):
        """Configure modern color scheme and styles"""
        self.colors = {
            'primary': '#2c3e50',      # Dark blue
            'secondary': '#34495e',    # Medium blue
            'success': '#27ae60',      # Green
            'danger': '#e74c3c',       # Red
            'warning': '#f39c12',      # Orange
            'info': '#3498db',         # Light blue
            'light': '#ecf0f1',        # Light gray
            'dark': '#2c3e50',         # Dark
            'white': '#ffffff'
        }
        
        style = ttk.Style()
        style.theme_use('clam')
        
        # Configure custom styles
        style.configure('Header.TFrame', background=self.colors['primary'])
        style.configure('Main.TFrame', background=self.colors['light'])
        style.configure('Card.TFrame', background=self.colors['white'], relief='raised')
        
        style.configure('Header.TLabel',
                       background=self.colors['primary'],
                       foreground=self.colors['white'],
                       font=('Helvetica', 24, 'bold'))
        
        style.configure('Subtitle.TLabel',
                       background=self.colors['primary'],
                       foreground=self.colors['light'],
                       font=('Helvetica', 10))
        
        style.configure('Primary.TButton',
                       background=self.colors['info'],
                       foreground=self.colors['white'],
                       font=('Helvetica', 10, 'bold'),
                       borderwidth=0)
        
        style.configure('Success.TButton',
                       background=self.colors['success'],
                       foreground=self.colors['white'],
                       font=('Helvetica', 10, 'bold'))
    
    def create_header(self):
        """Create application header"""
        header_frame = ttk.Frame(self.root, style='Header.TFrame', height=120)
        header_frame.pack(fill=tk.X, padx=0, pady=0)
        header_frame.pack_propagate(False)
        
        # Title
        title = ttk.Label(header_frame,
                         text="IoT Firmware Backdoor Detection",
                         style='Header.TLabel')
        title.pack(pady=(20, 5))
        
        subtitle = ttk.Label(header_frame,
                            text="Research Project: 25-26J-054 | Static Analysis & Signature Detection",
                            style='Subtitle.TLabel')
        subtitle.pack()
    
    def create_main_content(self):
        """Create main content area"""
        # Main container with padding
        main_container = ttk.Frame(self.root, style='Main.TFrame')
        main_container.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        # Left panel - Input and controls
        left_panel = self.create_control_panel(main_container)
        left_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))
        
        # Right panel - Results and logs
        right_panel = self.create_results_panel(main_container)
        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(10, 0))
    
    def create_control_panel(self, parent):
        """Create control panel with file selection and analysis controls"""
        panel = ttk.Frame(parent, style='Card.TFrame', relief='solid', borderwidth=1)
        
        # Section title
        title_label = tk.Label(panel,
                              text="Analysis Configuration",
                              font=('Helvetica', 14, 'bold'),
                              bg=self.colors['white'],
                              fg=self.colors['dark'])
        title_label.pack(pady=(15, 10), padx=15, anchor='w')
        
        # Separator
        ttk.Separator(panel, orient='horizontal').pack(fill=tk.X, padx=15)
        
        # File selection section
        file_frame = ttk.Frame(panel, style='Card.TFrame')
        file_frame.pack(fill=tk.X, padx=15, pady=15)
        
        file_label = tk.Label(file_frame,
                             text="Firmware Image:",
                             font=('Helvetica', 10, 'bold'),
                             bg=self.colors['white'])
        file_label.pack(anchor='w', pady=(0, 5))
        
        # File path entry and browse button
        path_frame = ttk.Frame(file_frame, style='Card.TFrame')
        path_frame.pack(fill=tk.X)
        
        self.path_entry = tk.Entry(path_frame,
                                   textvariable=self.firmware_path,
                                   font=('Helvetica', 10),
                                   relief='solid',
                                   borderwidth=1)
        self.path_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=5)
        
        browse_btn = tk.Button(path_frame,
                              text="Browse",
                              command=self.browse_file,
                              bg=self.colors['secondary'],
                              fg=self.colors['white'],
                              font=('Helvetica', 9, 'bold'),
                              relief='flat',
                              cursor='hand2',
                              padx=20,
                              pady=5)
        browse_btn.pack(side=tk.LEFT, padx=(10, 0))
        
        # Analysis buttons
        button_frame = ttk.Frame(panel, style='Card.TFrame')
        button_frame.pack(fill=tk.X, padx=15, pady=15)
        
        self.analyze_btn = tk.Button(button_frame,
                                     text="🔍 Start Analysis",
                                     command=self.start_analysis,
                                     bg=self.colors['info'],
                                     fg=self.colors['white'],
                                     font=('Helvetica', 11, 'bold'),
                                     relief='flat',
                                     cursor='hand2',
                                     padx=30,
                                     pady=10)
        self.analyze_btn.pack(fill=tk.X, pady=(0, 10))
        
        self.export_btn = tk.Button(button_frame,
                                    text="📄 Export PDF Report",
                                    command=self.export_pdf,
                                    bg=self.colors['success'],
                                    fg=self.colors['white'],
                                    font=('Helvetica', 11, 'bold'),
                                    relief='flat',
                                    cursor='hand2',
                                    padx=30,
                                    pady=10,
                                    state='disabled')
        self.export_btn.pack(fill=tk.X)
        
        # Progress indicator
        self.progress_frame = ttk.Frame(panel, style='Card.TFrame')
        self.progress_frame.pack(fill=tk.X, padx=15, pady=10)
        
        self.progress_label = tk.Label(self.progress_frame,
                                      text="Ready",
                                      font=('Helvetica', 9),
                                      bg=self.colors['white'],
                                      fg=self.colors['secondary'])
        self.progress_label.pack()
        
        self.progress_bar = ttk.Progressbar(self.progress_frame,
                                           mode='indeterminate')
        
        return panel
    
    def create_results_panel(self, parent):
        """Create results display panel"""
        panel = ttk.Frame(parent, style='Card.TFrame', relief='solid', borderwidth=1)
        
        # Section title
        title_label = tk.Label(panel,
                              text="Analysis Results",
                              font=('Helvetica', 14, 'bold'),
                              bg=self.colors['white'],
                              fg=self.colors['dark'])
        title_label.pack(pady=(15, 10), padx=15, anchor='w')
        
        ttk.Separator(panel, orient='horizontal').pack(fill=tk.X, padx=15)
        
        # Statistics cards (initially hidden)
        self.stats_container = ttk.Frame(panel, style='Card.TFrame')
        
        # Notebook for tabs
        self.notebook = ttk.Notebook(panel)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)
        
        # Summary tab
        summary_frame = ttk.Frame(self.notebook, style='Card.TFrame')
        self.notebook.add(summary_frame, text='📊 Summary')
        
        self.summary_text = scrolledtext.ScrolledText(summary_frame,
                                                     font=('Courier', 10),
                                                     wrap=tk.WORD,
                                                     relief='flat',
                                                     bg='#f8f9fa',
                                                     fg=self.colors['dark'])
        self.summary_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Threats tab
        threats_frame = ttk.Frame(self.notebook, style='Card.TFrame')
        self.notebook.add(threats_frame, text='⚠️ Detected Threats')
        
        self.threats_text = scrolledtext.ScrolledText(threats_frame,
                                                     font=('Courier', 9),
                                                     wrap=tk.WORD,
                                                     relief='flat',
                                                     bg='#fff3cd',
                                                     fg=self.colors['dark'])
        self.threats_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Analysis log tab
        log_frame = ttk.Frame(self.notebook, style='Card.TFrame')
        self.notebook.add(log_frame, text='📋 Analysis Log')
        
        self.log_text = scrolledtext.ScrolledText(log_frame,
                                                 font=('Courier', 9),
                                                 wrap=tk.WORD,
                                                 relief='flat',
                                                 bg='#1e1e1e',
                                                 fg='#00ff00')
        self.log_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        return panel
    
    def create_status_bar(self):
        """Create status bar at bottom"""
        status_frame = ttk.Frame(self.root, relief='sunken', borderwidth=1)
        status_frame.pack(side=tk.BOTTOM, fill=tk.X)
        
        self.status_label = tk.Label(status_frame,
                                    text="Ready to analyze firmware",
                                    font=('Helvetica', 9),
                                    anchor='w',
                                    padx=10,
                                    pady=5)
        self.status_label.pack(side=tk.LEFT, fill=tk.X, expand=True)
        
        self.version_label = tk.Label(status_frame,
                                     text="v1.0.0 | Research Project 25-26J-054",
                                     font=('Helvetica', 8),
                                     fg='gray',
                                     padx=10,
                                     pady=5)
        self.version_label.pack(side=tk.RIGHT)
    
    def browse_file(self):
        """Open file browser to select firmware"""
        filename = filedialog.askopenfilename(
            title="Select Firmware Image",
            filetypes=[
                ("All Files", "*.*"),
                ("Binary Files", "*.bin"),
                ("ELF Files", "*.elf"),
                ("Firmware Images", "*.img"),
            ]
        )
        
        if filename:
            self.firmware_path.set(filename)
            self.log(f"Selected firmware: {os.path.basename(filename)}")
    
    def start_analysis(self):
        """Start firmware analysis in background thread"""
        firmware = self.firmware_path.get()
        
        if not firmware:
            messagebox.showwarning("No File Selected", "Please select a firmware file to analyze.")
            return
        
        if not os.path.exists(firmware):
            messagebox.showerror("File Not Found", f"The selected file does not exist:\n{firmware}")
            return
        
        if self.analysis_running:
            messagebox.showinfo("Analysis Running", "An analysis is already in progress.")
            return
        
        # Clear previous results
        self.summary_text.delete(1.0, tk.END)
        self.threats_text.delete(1.0, tk.END)
        self.log_text.delete(1.0, tk.END)
        
        # Disable buttons and show progress
        self.analyze_btn.config(state='disabled')
        self.export_btn.config(state='disabled')
        self.progress_bar.pack(fill=tk.X, pady=5)
        self.progress_bar.start(10)
        self.progress_label.config(text="Analyzing firmware...")
        self.analysis_running = True
        
        # Start analysis in background thread
        thread = threading.Thread(target=self.run_analysis, args=(firmware,), daemon=True)
        thread.start()
    
    def run_analysis(self, firmware_path):
        """Run analysis in background thread"""
        try:
            self.log("="*70)
            self.log("FIRMWARE ANALYSIS STARTED")
            self.log("="*70)
            self.log(f"Firmware: {os.path.basename(firmware_path)}")
            self.log("")
            
            # Create detector instance
            self.detector = BackdoorDetector()
            
            # Run analysis
            self.log("Initializing detection modules...")
            report = self.detector.analyze_firmware(firmware_path)
            
            # Store report
            self.report_data = report
            
            # Display results
            self.root.after(0, self.display_results, report)
            
        except Exception as e:
            self.log(f"ERROR: {str(e)}")
            self.root.after(0, messagebox.showerror, "Analysis Failed", f"An error occurred:\n{str(e)}")
        
        finally:
            self.analysis_running = False
            self.root.after(0, self.analysis_complete)
    
    def display_results(self, report):
        """Display analysis results in GUI"""
        if 'error' in report:
            self.summary_text.insert(tk.END, f"Analysis Error: {report['error']}\n")
            return
        
        # Display summary
        summary = report['summary']
        self.summary_text.insert(tk.END, "DETECTION SUMMARY\n")
        self.summary_text.insert(tk.END, "="*60 + "\n\n")
        self.summary_text.insert(tk.END, f"Total Files Analyzed: {summary['total_files_analyzed']}\n")
        self.summary_text.insert(tk.END, f"Threats Detected: {summary['threats_detected']}\n\n")
        
        self.summary_text.insert(tk.END, "Severity Breakdown:\n")
        self.summary_text.insert(tk.END, f"  🔴 CRITICAL: {summary['critical_threats']}\n")
        self.summary_text.insert(tk.END, f"  🟠 HIGH:     {summary['high_threats']}\n")
        self.summary_text.insert(tk.END, f"  🟡 MEDIUM:   {summary['medium_threats']}\n")
        self.summary_text.insert(tk.END, f"  🟢 LOW:      {summary['low_threats']}\n\n")
        
        self.summary_text.insert(tk.END, "Research Metrics:\n")
        self.summary_text.insert(tk.END, f"  Architecture Distribution: {report['research_metrics']['architecture_distribution']}\n")
        self.summary_text.insert(tk.END, f"  Avg Entropy by Arch: {report['research_metrics']['avg_entropy_by_arch']}\n")
        self.summary_text.insert(tk.END, f"  Decoding Effectiveness: {report['research_metrics']['decoding_effectiveness']}\n")
        
        # Display threats
        if report['detections']:
            self.threats_text.insert(tk.END, "TOP DETECTED THREATS\n")
            self.threats_text.insert(tk.END, "="*60 + "\n\n")
            
            for i, detection in enumerate(report['detections'][:10], 1):
                self.threats_text.insert(tk.END, f"{i}. {detection['file_name']}\n")
                self.threats_text.insert(tk.END, f"   Threat Score: {detection['threat_score']}\n")
                self.threats_text.insert(tk.END, f"   Severity: {detection['severity']}\n")
                self.threats_text.insert(tk.END, f"   Signatures Matched: {len(detection['signature_matches'])}\n")
                self.threats_text.insert(tk.END, f"   Entropy: {detection['preprocessing']['original_entropy']:.2f}\n")
                self.threats_text.insert(tk.END, "\n")
        else:
            self.threats_text.insert(tk.END, "No significant threats detected.\n")
        
        self.log("\n" + "="*70)
        self.log("ANALYSIS COMPLETE")
        self.log("="*70)
        self.log(f"Threats found: {summary['threats_detected']}")
    
    def analysis_complete(self):
        """Called when analysis is complete"""
        self.progress_bar.stop()
        self.progress_bar.pack_forget()
        self.progress_label.config(text="Analysis complete!")
        self.analyze_btn.config(state='normal')
        self.export_btn.config(state='normal')
        self.status_label.config(text="Analysis complete - Ready to export report")
    
    def export_pdf(self):
        """Export analysis report as PDF"""
        if not self.report_data:
            messagebox.showwarning("No Data", "No analysis data available to export.")
            return
        
        # Ask for save location
        filename = filedialog.asksaveasfilename(
            title="Save PDF Report",
            defaultextension=".pdf",
            filetypes=[("PDF Files", "*.pdf")],
            initialfile=f"firmware_analysis_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        )
        
        if not filename:
            return
        
        try:
            self.status_label.config(text="Generating PDF report...")
            self.generate_pdf_report(filename, self.report_data)
            self.status_label.config(text=f"PDF report saved: {os.path.basename(filename)}")
            messagebox.showinfo("Success", f"PDF report saved successfully:\n{filename}")
            
        except Exception as e:
            messagebox.showerror("Export Failed", f"Failed to generate PDF:\n{str(e)}")
            self.status_label.config(text="PDF export failed")
    
    def generate_pdf_report(self, filename, report):
        """Generate professional PDF report"""
        doc = SimpleDocTemplate(filename, pagesize=A4,
                               leftMargin=0.75*inch, rightMargin=0.75*inch,
                               topMargin=0.75*inch, bottomMargin=0.75*inch)
        
        # Container for PDF elements
        story = []
        styles = getSampleStyleSheet()
        
        # Custom styles
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=HexColor('#2c3e50'),
            spaceAfter=12,
            alignment=TA_CENTER
        )
        
        heading_style = ParagraphStyle(
            'CustomHeading',
            parent=styles['Heading2'],
            fontSize=14,
            textColor=HexColor('#34495e'),
            spaceAfter=10,
            spaceBefore=12
        )
        
        # Title page
        story.append(Spacer(1, 1.5*inch))
        story.append(Paragraph("IoT Firmware Backdoor Detection Report", title_style))
        story.append(Spacer(1, 0.3*inch))
        story.append(Paragraph(f"Research Project: 25-26J-054", styles['Normal']))
        story.append(Paragraph(f"Analysis Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles['Normal']))
        story.append(Paragraph(f"Firmware: {self.firmware_path.get()}", styles['Normal']))
        story.append(Spacer(1, 0.5*inch))
        story.append(HRFlowable(width="100%", thickness=2, color=HexColor('#3498db')))
        
        story.append(PageBreak())
        
        # Executive Summary
        story.append(Paragraph("Executive Summary", heading_style))
        summary = report['summary']
        
        summary_data = [
            ['Metric', 'Value'],
            ['Total Files Analyzed', str(summary['total_files_analyzed'])],
            ['Threats Detected', str(summary['threats_detected'])],
            ['Critical Threats', str(summary['critical_threats'])],
            ['High Threats', str(summary['high_threats'])],
            ['Medium Threats', str(summary['medium_threats'])],
            ['Low Threats', str(summary['low_threats'])]
        ]
        
        summary_table = Table(summary_data, colWidths=[3*inch, 2*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), HexColor('#3498db')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        story.append(summary_table)
        story.append(Spacer(1, 0.3*inch))
        
        # Research Metrics
        story.append(Paragraph("Research Metrics", heading_style))
        metrics = report['research_metrics']
        
        story.append(Paragraph(f"<b>Architecture Distribution:</b> {metrics['architecture_distribution']}", styles['Normal']))
        story.append(Paragraph(f"<b>Average Entropy by Architecture:</b> {metrics['avg_entropy_by_arch']}", styles['Normal']))
        story.append(Paragraph(f"<b>Decoding Effectiveness:</b> {metrics['decoding_effectiveness']}", styles['Normal']))
        story.append(Spacer(1, 0.3*inch))
        
        # Detected Threats
        if report['detections']:
            story.append(PageBreak())
            story.append(Paragraph("Detected Threats (Detailed)", heading_style))
            
            for i, detection in enumerate(report['detections'][:20], 1):
                story.append(Paragraph(f"<b>{i}. {detection['file_name']}</b>", styles['Normal']))
                story.append(Paragraph(f"Threat Score: {detection['threat_score']} | Severity: {detection['severity']}", styles['Normal']))
                story.append(Paragraph(f"Entropy: {detection['preprocessing']['original_entropy']:.2f}", styles['Normal']))
                story.append(Paragraph(f"Signature Matches: {len(detection['signature_matches'])}", styles['Normal']))
                story.append(Spacer(1, 0.2*inch))
        
        # Build PDF
        doc.build(story)
    
    def log(self, message):
        """Add message to log queue"""
        self.log_queue.put(message)
    
    def process_log_queue(self):
        """Process log messages from queue"""
        try:
            while True:
                message = self.log_queue.get_nowait()
                self.log_text.insert(tk.END, message + "\n")
                self.log_text.see(tk.END)
        except queue.Empty:
            pass
        
        # Schedule next check
        self.root.after(100, self.process_log_queue)


def main():
    """Launch GUI application"""
    root = tk.Tk()
    app = FirmwareDetectorGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
