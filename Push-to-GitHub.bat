@echo off
setlocal
cd /d "%~dp0"
title PromptFirewall - Push to GitHub

echo ============================================================
echo   PromptFirewall v4.0.0 - one-click push to GitHub
echo   Repo: https://github.com/royal-rishi/PromptFirewall
echo ============================================================
echo.

where git >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Git is not installed or not on PATH.
  echo Install Git from https://git-scm.com/download/win then run this file again.
  pause
  exit /b 1
)

if not exist ".git" (
  echo Initializing git repository...
  git init
)

git config user.name >nul 2>nul
if errorlevel 1 (
  echo Setting git identity...
  git config user.name "Rishikesh Kumar"
  git config user.email "rishikesh.82108@gmail.com"
)

echo Adding all files...
git add .

echo Committing...
git commit -m "PromptFirewall v4.0.0 - AI Security Platform"

git branch -M main

git remote get-url origin >nul 2>nul
if errorlevel 1 (
  git remote add origin https://github.com/royal-rishi/PromptFirewall.git
) else (
  git remote set-url origin https://github.com/royal-rishi/PromptFirewall.git
)

echo.
echo Pushing to GitHub... a browser window may open for GitHub sign-in.
echo Use the royal-rishi account.
echo.
git push -u origin main --force

if errorlevel 1 (
  echo.
  echo [ERROR] Push failed. Take a screenshot of the error above and send it in chat.
) else (
  echo.
  echo [SUCCESS] Code is live at https://github.com/royal-rishi/PromptFirewall
  echo Now tell Muse "push ho gaya" - it will verify the repo and update the PPT.
)
echo.
pause
