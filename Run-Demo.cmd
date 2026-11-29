@echo off
cd /d "%~dp0"
py -3 app.py --rules --offline --interval 0
pause
