# ============================================================
#  FSCDT Setup Script
#  Double-click this file to run it on Windows 10
#  It will: check Git, push your project to GitHub
# ============================================================

Write-Host ""
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "  FSCDT - Automated Setup Script" -ForegroundColor Cyan
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host ""

# ── Step 1: Check if Git is installed ────────────────────────
Write-Host "Checking if Git is installed..." -ForegroundColor Yellow
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Write-Host ""
    Write-Host "Git is NOT installed." -ForegroundColor Red
    Write-Host "Opening the Git download page now..." -ForegroundColor Yellow
    Start-Process "https://git-scm.com/download/win"
    Write-Host ""
    Write-Host "INSTRUCTIONS:" -ForegroundColor Green
    Write-Host "  1. Download and install Git with all default settings"
    Write-Host "  2. After install is complete, come back and run this script again"
    Write-Host ""
    Read-Host "Press Enter to exit"
    exit
}
Write-Host "Git is installed." -ForegroundColor Green

# ── Step 2: Ask for GitHub username ──────────────────────────
Write-Host ""
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "  GITHUB SETUP" -ForegroundColor Cyan
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "You need a free GitHub account." -ForegroundColor Yellow
Write-Host "If you don't have one, opening GitHub signup now..."
$hasAccount = Read-Host "Do you already have a GitHub account? (yes/no)"
if ($hasAccount -eq "no") {
    Start-Process "https://github.com/signup"
    Write-Host ""
    Write-Host "  1. Create your account at GitHub"
    Write-Host "  2. Verify your email"
    Write-Host "  3. Come back here and press Enter to continue"
    Read-Host "Press Enter when your GitHub account is ready"
}

Write-Host ""
$githubUser = Read-Host "Enter your GitHub username"
if ([string]::IsNullOrWhiteSpace($githubUser)) {
    Write-Host "No username entered. Exiting." -ForegroundColor Red
    Read-Host "Press Enter to exit"
    exit
}

# ── Step 3: Open GitHub to create a new repo ─────────────────
Write-Host ""
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "  CREATE GITHUB REPOSITORY" -ForegroundColor Cyan
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Opening GitHub to create a new repository..." -ForegroundColor Yellow
Start-Process "https://github.com/new"
Write-Host ""
Write-Host "In the browser window that just opened:" -ForegroundColor Green
Write-Host "  1. Repository name:  fscdt-web"
Write-Host "  2. Set to:           Private"
Write-Host "  3. Click:            Create repository"
Write-Host "  4. Come back here"
Write-Host ""
Read-Host "Press Enter once you have created the repository"

# ── Step 4: Initialize and push to GitHub ────────────────────
Write-Host ""
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "  UPLOADING PROJECT TO GITHUB" -ForegroundColor Cyan
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host ""

# Change to the folder where this script lives
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
Set-Location $scriptDir
Write-Host "Working in: $scriptDir" -ForegroundColor Gray

# Configure git identity if not set
$gitEmail = git config --global user.email 2>$null
if ([string]::IsNullOrWhiteSpace($gitEmail)) {
    $userEmail = Read-Host "Enter your GitHub email address"
    git config --global user.email "$userEmail"
    git config --global user.name "$githubUser"
}

# Remove existing git folder if present so we start fresh
if (Test-Path ".git") {
    Write-Host "Removing existing git folder..." -ForegroundColor Gray
    Remove-Item -Recurse -Force ".git"
}

Write-Host "Initializing repository..." -ForegroundColor Yellow
git init
git add .
git commit -m "FSCDT initial commit"
git branch -M main

$repoUrl = "https://github.com/$githubUser/fscdt-web.git"
Write-Host "Connecting to: $repoUrl" -ForegroundColor Yellow
git remote add origin $repoUrl

Write-Host ""
Write-Host "Pushing to GitHub..." -ForegroundColor Yellow
Write-Host "(A login popup or username/password prompt will appear - use your GitHub credentials)" -ForegroundColor Gray
Write-Host ""
git push -u origin main

if ($LASTEXITCODE -eq 0) {
    Write-Host ""
    Write-Host "=====================================" -ForegroundColor Green
    Write-Host "  SUCCESS! Project is on GitHub." -ForegroundColor Green
    Write-Host "=====================================" -ForegroundColor Green
} else {
    Write-Host ""
    Write-Host "Push failed. Common reasons:" -ForegroundColor Red
    Write-Host "  - Wrong username or password"
    Write-Host "  - Repository 'fscdt-web' was not created on GitHub"
    Write-Host "  - GitHub now requires a Personal Access Token instead of password"
    Write-Host ""
    Write-Host "To create a token:" -ForegroundColor Yellow
    Write-Host "  1. Go to https://github.com/settings/tokens/new"
    Write-Host "  2. Name it 'fscdt', tick 'repo', click Generate"
    Write-Host "  3. Copy the token"
    Write-Host "  4. When git asks for password, paste the token instead"
    Start-Process "https://github.com/settings/tokens/new"
    Write-Host ""
    Read-Host "Fix the above then press Enter to retry push"
    git push -u origin main
}

# ── Step 5: Open Railway ──────────────────────────────────────
Write-Host ""
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "  NOW DEPLOY ON RAILWAY (FREE CLOUD)" -ForegroundColor Cyan
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Opening Railway now..." -ForegroundColor Yellow
Start-Process "https://railway.app"
Write-Host ""
Write-Host "Do these steps on the Railway website:" -ForegroundColor Green
Write-Host ""
Write-Host "  1.  Click  'Login with GitHub'  and approve"
Write-Host "  2.  Click  'New Project'"
Write-Host "  3.  Click  'Deploy from GitHub repo'"
Write-Host "  4.  Select 'fscdt-web' from the list"
Write-Host "  5.  Wait 3-5 minutes for the build to finish"
Write-Host "  6.  Click  '+ New Service' -> Database -> MySQL"
Write-Host "  7.  Click the MySQL service -> Data tab"
Write-Host "  8.  Open the file  sql\schema.sql  (in this folder) in Notepad"
Write-Host "  9.  Copy all the text, paste into Railway query box, click Run"
Write-Host "  10. Click your App service -> Settings -> Networking -> Generate Domain"
Write-Host "  11. Click the URL Railway gives you --- that is your front page!"
Write-Host ""
Write-Host "Opening schema.sql in Notepad for you to copy..." -ForegroundColor Yellow
Start-Process "notepad.exe" "$scriptDir\sql\schema.sql"
Write-Host ""
Write-Host "=====================================" -ForegroundColor Green
Write-Host "  All done! Follow steps above on" -ForegroundColor Green
Write-Host "  the Railway website to go live." -ForegroundColor Green
Write-Host "=====================================" -ForegroundColor Green
Write-Host ""
Read-Host "Press Enter to exit"
