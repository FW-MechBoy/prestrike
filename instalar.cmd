@echo off
rem Doble clic para instalar Prestrike. Pide permiso de administrador.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0instalar.ps1" %*
if errorlevel 1 pause
