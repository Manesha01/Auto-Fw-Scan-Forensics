#!/usr/bin/env python3
"""
Firmware Security Scanner - Cross-Platform Setup
Works on Windows, Linux, and macOS
"""

import os
import sys
import subprocess
import platform
from pathlib import Path

class CrossPlatformSetup:
    """Setup script that works on all platforms"""
    
    def __init__(self):
        self.system = platform.system()
        self.script_dir = Path(__file__).parent.absolute()
        self.venv_dir = self.script_dir / "venv"
        
        print("="*50)
        print("Firmware Security Scanner - Setup")
        print("="*50)
        print(f"Platform: {self.system}")
        print(f"Location: {self.script_dir}")
        print()
    
    def check_python(self):
        """Check Python version"""
        print("[1/5] Checking Python version...")
        
        if sys.version_info < (3, 7):
            print("❌ Python 3.7+ required")
            print(f"   Current: Python {sys.version_info.major}.{sys.version_info.minor}")
            return False
        
        print(f"✓ Python {sys.version_info.major}.{sys.version_info.minor} found")
        return True
    
    def create_venv(self):
        """Create virtual environment"""
        print("\n[2/5] Creating virtual environment...")
        
        if self.venv_dir.exists():
            print("✓ Virtual environment already exists")
            return True
        
        try:
            subprocess.run([sys.executable, "-m", "venv", str(self.venv_dir)], 
                         check=True)
            print("✓ Virtual environment created")
            return True
        except subprocess.CalledProcessError:
            print("❌ Failed to create virtual environment")
            return False
    
    def get_pip_command(self):
        """Get pip command for current platform"""
        if self.system == "Windows":
            return str(self.venv_dir / "Scripts" / "pip.exe")
        else:
            return str(self.venv_dir / "bin" / "pip")
    
    def get_python_command(self):
        """Get python command for current platform"""
        if self.system == "Windows":
            return str(self.venv_dir / "Scripts" / "python.exe")
        else:
            return str(self.venv_dir / "bin" / "python")
    
    def install_packages(self):
        """Install required Python packages"""
        print("\n[3/5] Installing Python packages...")
        
        pip_cmd = self.get_pip_command()
        
        packages = [
            "reportlab",
            "yara-python"
        ]
        
        try:
            # Upgrade pip first
            subprocess.run([pip_cmd, "install", "--upgrade", "pip"], 
                         check=True, capture_output=True)
            
            # Install packages
            for package in packages:
                print(f"  Installing {package}...")
                subprocess.run([pip_cmd, "install", package], 
                             check=True, capture_output=True)
            
            print("✓ All packages installed")
            return True
        except subprocess.CalledProcessError as e:
            print(f"❌ Failed to install packages: {e}")
            return False
    
    def create_launcher_windows(self):
        """Create Windows launcher"""
        print("\n[4/5] Creating Windows launcher...")
        
        # Batch file launcher (with console)
        batch_file = self.script_dir / "FirmwareScanner.bat"
        batch_content = f"""@echo off
cd /d "%~dp0"

if not exist "venv\\Scripts\\python.exe" (
    echo Virtual environment not found!
    pause
    exit /b 1
)

venv\\Scripts\\python.exe firmware_detector_gui.py
pause
"""
        
        with open(batch_file, 'w') as f:
            f.write(batch_content)
        
        print(f"✓ Created: {batch_file.name}")
        
        # VBS launcher (no console - silent)
        vbs_file = self.script_dir / "FirmwareScanner.vbs"
        vbs_content = f"""Set objShell = CreateObject("WScript.Shell")
objShell.CurrentDirectory = "{self.script_dir}"
objShell.Run "venv\\Scripts\\pythonw.exe firmware_detector_gui.py", 0, False
"""
        
        with open(vbs_file, 'w') as f:
            f.write(vbs_content)
        
        print(f"✓ Created: {vbs_file.name}")
        
        # PowerShell launcher (alternative)
        ps1_file = self.script_dir / "FirmwareScanner.ps1"
        ps1_content = f"""Set-Location "{self.script_dir}"
if (Test-Path "venv\\Scripts\\pythonw.exe") {{
    Start-Process "venv\\Scripts\\pythonw.exe" -ArgumentList "firmware_detector_gui.py" -WindowStyle Hidden
}} else {{
    Write-Host "Virtual environment not found!"
    pause
}}
"""
        
        with open(ps1_file, 'w') as f:
            f.write(ps1_content)
        
        print(f"✓ Created: {ps1_file.name}")
        
        return True
    
    def create_launcher_linux(self):
        """Create Linux launcher"""
        print("\n[4/5] Creating Linux launcher...")
        
        launcher_file = self.script_dir / "FirmwareScanner.sh"
        launcher_content = f"""#!/bin/bash
cd "{self.script_dir}"

if [ ! -f "venv/bin/python" ]; then
    zenity --error --text="Virtual environment not found!" 2>/dev/null || \\
    echo "Virtual environment not found!"
    exit 1
fi

venv/bin/python firmware_detector_gui.py &
"""
        
        with open(launcher_file, 'w') as f:
            f.write(launcher_content)
        
        # Make executable
        launcher_file.chmod(0o755)
        
        print(f"✓ Created: {launcher_file.name}")
        
        # Create desktop entry
        desktop_dir = Path.home() / ".local" / "share" / "applications"
        desktop_dir.mkdir(parents=True, exist_ok=True)
        
        desktop_file = desktop_dir / "firmware-security-scanner.desktop"
        desktop_content = f"""[Desktop Entry]
Version=1.0
Type=Application
Name=Firmware Security Scanner
Comment=IoT Firmware Backdoor Detection
Exec={launcher_file}
Icon=security-high
Path={self.script_dir}
Terminal=false
Categories=Security;Development;
StartupNotify=true
"""
        
        with open(desktop_file, 'w') as f:
            f.write(desktop_content)
        
        desktop_file.chmod(0o755)
        
        print(f"✓ Created menu entry: {desktop_file}")
        
        # Create desktop shortcut
        desktop_path = Path.home() / "Desktop"
        if desktop_path.exists():
            desktop_shortcut = desktop_path / "firmware-security-scanner.desktop"
            with open(desktop_shortcut, 'w') as f:
                f.write(desktop_content)
            desktop_shortcut.chmod(0o755)
            print(f"✓ Created desktop shortcut")
        
        # Update desktop database
        try:
            subprocess.run(["update-desktop-database", str(desktop_dir)], 
                         capture_output=True, timeout=5)
        except:
            pass
        
        return True
    
    def create_launcher_macos(self):
        """Create macOS launcher"""
        print("\n[4/5] Creating macOS launcher...")
        
        launcher_file = self.script_dir / "FirmwareScanner.command"
        launcher_content = f"""#!/bin/bash
cd "{self.script_dir}"

if [ ! -f "venv/bin/python" ]; then
    osascript -e 'tell app "System Events" to display dialog "Virtual environment not found!"'
    exit 1
fi

venv/bin/python firmware_detector_gui.py &
"""
        
        with open(launcher_file, 'w') as f:
            f.write(launcher_content)
        
        launcher_file.chmod(0o755)
        
        print(f"✓ Created: {launcher_file.name}")
        print("  (Double-click this file to launch)")
        
        return True
    
    def create_launchers(self):
        """Create platform-specific launchers"""
        if self.system == "Windows":
            return self.create_launcher_windows()
        elif self.system == "Darwin":  # macOS
            return self.create_launcher_macos()
        else:  # Linux
            return self.create_launcher_linux()
    
    def create_readme(self):
        """Create usage instructions"""
        print("\n[5/5] Creating README...")
        
        if self.system == "Windows":
            instructions = """
Firmware Security Scanner - Usage Instructions (Windows)
========================================================

HOW TO LAUNCH:
1. Double-click "FirmwareScanner.vbs" (NO console window - RECOMMENDED)
   OR
2. Double-click "FirmwareScanner.bat" (shows console window)
   OR
3. Right-click "FirmwareScanner.vbs" -> "Send to" -> "Desktop (create shortcut)"

TROUBLESHOOTING:
- If Windows Defender blocks: Right-click -> Properties -> Unblock
- If script doesn't run: Right-click -> Open with -> Windows Script Host

FEATURES:
✓ Scans ALL files in firmware
✓ Detects obfuscated backdoors
✓ Parallel processing (fast)
✓ Exports PDF reports
✓ Low false positives
"""
        elif self.system == "Darwin":
            instructions = """
Firmware Security Scanner - Usage Instructions (macOS)
======================================================

HOW TO LAUNCH:
1. Double-click "FirmwareScanner.command"
   OR
2. Right-click -> Open (first time only, for security)
   OR
3. Drag to Dock for quick access

TROUBLESHOOTING:
- If "unidentified developer" error: System Preferences -> Security -> Allow
- If permission denied: chmod +x FirmwareScanner.command

FEATURES:
✓ Scans ALL files in firmware
✓ Detects obfuscated backdoors
✓ Parallel processing (fast)
✓ Exports PDF reports
✓ Low false positives
"""
        else:  # Linux
            instructions = """
Firmware Security Scanner - Usage Instructions (Linux)
======================================================

HOW TO LAUNCH:
1. Search "Firmware Security Scanner" in applications menu
   OR
2. Double-click "FirmwareScanner.sh"
   OR
3. Double-click desktop shortcut

TROUBLESHOOTING:
- If desktop shortcut doesn't work: chmod +x FirmwareScanner.sh
- If not in menu: update-desktop-database ~/.local/share/applications/

FEATURES:
✓ Scans ALL files in firmware
✓ Detects obfuscated backdoors
✓ Parallel processing (fast)
✓ Exports PDF reports
✓ Low false positives
"""
        
        readme_file = self.script_dir / "HOW_TO_USE.txt"
        with open(readme_file, 'w') as f:
            f.write(instructions)
        
        print(f"✓ Created: {readme_file.name}")
        return True
    
    def run_setup(self):
        """Run complete setup"""
        steps = [
            self.check_python,
            self.create_venv,
            self.install_packages,
            self.create_launchers,
            self.create_readme
        ]
        
        for step in steps:
            if not step():
                print("\n❌ Setup failed!")
                return False
        
        print("\n" + "="*50)
        print("✓ Setup Complete!")
        print("="*50)
        
        if self.system == "Windows":
            print("\nTO LAUNCH:")
            print("  Double-click: FirmwareScanner.vbs")
            print("  (or FirmwareScanner.bat to see console)")
            print("\nTO CREATE SHORTCUT:")
            print("  Right-click FirmwareScanner.vbs")
            print("  -> Send to -> Desktop")
        elif self.system == "Darwin":
            print("\nTO LAUNCH:")
            print("  Double-click: FirmwareScanner.command")
            print("\nTO ADD TO DOCK:")
            print("  Drag FirmwareScanner.command to Dock")
        else:
            print("\nTO LAUNCH:")
            print("  1. Search 'Firmware Security Scanner' in apps menu")
            print("  2. Or double-click desktop shortcut")
            print("  3. Or run: ./FirmwareScanner.sh")
        
        print("\nRead HOW_TO_USE.txt for more details")
        print()
        
        return True


def main():
    """Main entry point"""
    setup = CrossPlatformSetup()
    success = setup.run_setup()
    
    if not success:
        sys.exit(1)
    
    # Wait for user on Windows
    if platform.system() == "Windows":
        input("\nPress Enter to exit...")


if __name__ == "__main__":
    main()
