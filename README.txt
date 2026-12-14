File Integrity Verification Tool (Flask + SQLite + SHA-256)

Needs Python 3.8+ and internet for the first install of Flask.
Windows     : extract the zip, double-click run_windows.bat
Linux/macOS : python3 -m pip install -r requirements.txt && python3 app.py
Then open http://127.0.0.1:5000 (refresh if the page opens before the server starts).

Demo: Create account > Register files (a .txt) > Verify (intact)
      > change one character in the .txt > Verify again (modified) > History > CSV.

Only hashes are stored (integrity.db); uploaded files are not kept by the app.
This is a local project server, not for public hosting.
