@echo off
cd /d "%~dp0"
start "" pyw -3 main.py || start "" pythonw main.py
