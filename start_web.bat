@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ============================================================================
echo   ReviewLab BDD100K - Tro ly Luna ^& Prompt Injection Security Lab
echo   Trinh duyet se tu dong mo tai: http://127.0.0.1:7860
echo   (Nhan Ctrl+C trong cua so nay de dung may chu khi dung xong)
echo ============================================================================
python web_app.py
pause
