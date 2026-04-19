AutoFwScan-Forensics — Integrated Dashboard
==========================================

HOW TO RUN
----------
    python dashboard.py

REQUIRED FOLDER STRUCTURE
--------------------------
Place your existing module files exactly here:

    project/
    ├── dashboard.py                          ← NEW (provided)
    ├── reports/                              ← auto-created
    ├── uploads/                              ← auto-created
    └── modules/
        ├── __init__.py                       ← empty file (provided)
        │
        ├── entropy/
        │   ├── __init__.py                   ← empty file (provided)
        │   └── entropy_analysis.py           ← MODIFIED (provided)
        │
        ├── static/
        │   ├── __init__.py                   ← empty file (provided)
        │   ├── gui.py                        ← MODIFIED (provided)
        │   ├── module_static.py              ← YOUR ORIGINAL FILE (copy here)
        │   └── firmware_backdoor_detector.py ← YOUR ORIGINAL FILE (copy here)
        │
        └── integrity/
            ├── __init__.py                   ← empty file (provided)
            ├── gui_launcher.py               ← MODIFIED (provided)
            ├── gui_report.py                 ← YOUR ORIGINAL FILE (copy here)
            ├── core.py                       ← YOUR ORIGINAL FILE (copy here)
            ├── baseline_db.py                ← YOUR ORIGINAL FILE (copy here)
            ├── compare.py                    ← YOUR ORIGINAL FILE (copy here)
            ├── verify.py                     ← YOUR ORIGINAL FILE (copy here)
            ├── checks.py                     ← YOUR ORIGINAL FILE (copy here)
            ├── baseline_schema.sql           ← YOUR ORIGINAL FILE (copy here)
            └── baseline.db                   ← YOUR POPULATED DB  (copy here)

WHAT CHANGED IN EACH MODULE
-----------------------------
entropy_analysis.py
  • ForensicApp now inherits tk.Toplevel (was tk.Tk) so it works as a child window
  • Accepts optional (parent, firmware_path) arguments
  • If firmware_path given → pre-fills path and auto-runs after 300 ms
  • Added run_entropy_analysis()  — headless runner for dashboard background thread
  • Added launch_entropy_gui()    — opens GUI pre-filled from dashboard

modules/static/gui.py
  • No changes to StaticProgressWindow — already accepts firmware_path
  • Added launch_static_gui() helper at the bottom

modules/integrity/gui_launcher.py
  • LauncherWindow now inherits CTkToplevel (was CTk) so it works as child
  • Accepts optional (parent, firmware_path, report_dir, completion_callback)
  • If firmware_path given → _prefill_and_start() called automatically
  • Added launch_integrity_gui() helper at the bottom

DASHBOARD BEHAVIOUR
--------------------
1. Select firmware with "Browse Firmware…"
2. Tick/untick modules as needed
3. Click "▶ Run All Selected"
4. All selected modules run in parallel background threads
5. Each card shows live progress — QUEUED → RUNNING → DONE/ERROR
6. When done:
   • Entropy  → entropy window opens automatically (with chart)
   • Static   → report viewable via "View Report →" button
   • Integrity → integrity report window opens automatically
7. "View Report →" in each card re-opens the report at any time

DEPENDENCIES
-------------
    pip install customtkinter numpy matplotlib
    pip install yara-python reportlab   (for static module)
    pip install pycryptodome            (for integrity crypto check, optional)
