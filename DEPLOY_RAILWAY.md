# Deploy FSCDT to Railway (Free Cloud) — Step by Step

Railway is a free open-source cloud platform. You get a public HTTPS URL, 
MySQL 5.7, and automatic Docker deployment — no credit card required for the 
Starter plan (500 hours/month free).

---

## What you need on your Windows laptop

- A free GitHub account: https://github.com
- A free Railway account: https://railway.app  (sign up with GitHub)
- Git for Windows: https://git-scm.com/download/win  (one-time install)

That's it. No Java, no Maven, no Tomcat, no MySQL needed locally.
Railway builds and runs everything in the cloud.

---

## Step 1 — Put the project on GitHub

1. Go to https://github.com/new
2. Create a new **private** repository, name it `fscdt-web`, click Create
3. Open **Git Bash** (installed with Git for Windows) on your laptop
4. Run these commands (replace YOUR_USERNAME with your GitHub username):

```bash
cd path/to/fscdt-deploy        # the folder containing this file
git init
git add .
git commit -m "FSCDT initial commit"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/fscdt-web.git
git push -u origin main
```

---

## Step 2 — Create a Railway project

1. Go to https://railway.app and log in
2. Click **New Project**
3. Choose **Deploy from GitHub repo**
4. Select `fscdt-web` from the list
5. Railway detects the `Dockerfile` and starts building automatically

---

## Step 3 — Add a MySQL database

1. Inside your Railway project, click **+ New Service**
2. Choose **Database → MySQL**
3. Railway creates a MySQL 5.7 instance and automatically sets the environment
   variables `MYSQLHOST`, `MYSQLPORT`, `MYSQLDATABASE`, `MYSQLUSER`,
   `MYSQLPASSWORD` — your app reads these automatically, nothing to configure

---

## Step 4 — Run the database schema

1. Click the **MySQL** service in Railway
2. Go to the **Data** tab (or **Query** tab)
3. Paste the contents of `sql/schema.sql` and click **Run**

This creates the four tables: `accounts`, `groups`, `system_keys`, `stored_objects`.

---

## Step 5 — Get your public URL

1. Click your **app service** (the Tomcat one) in Railway
2. Go to **Settings → Networking → Generate Domain**
3. Railway gives you a URL like:  `https://fscdt-web-production.up.railway.app`

Open that URL in your browser — the FSCDT login/register page loads.

---

## Step 6 — Done. Use the app

Everything runs in the cloud. You only need the URL.

- Register as a Data Owner (tick role:doctor, dept:cardiology, group:hospitalA)
- Register as a Data User
- Log in, upload a file — it is encrypted by CP-ABE+AES-256-GCM before storage
- Switch users, decrypt — works only if attributes satisfy the policy
- Migrate between cloud-east and cloud-west
- Click Attack to verify all three attack surfaces are BLOCKED

---

## Optional: Run locally first with Docker Desktop

If you want to test on your own laptop before deploying:

1. Install Docker Desktop for Windows: https://www.docker.com/products/docker-desktop/
2. Open PowerShell in the fscdt-deploy folder and run:

```powershell
docker compose up --build
```

3. Open http://localhost:8080 in your browser

The MySQL data is persisted in a Docker volume so it survives restarts.

---

## Troubleshooting Railway

**Build fails** — click the build log in Railway. Most common cause: Maven
dependency download timeout. Click **Redeploy** and it retries.

**App crashes on start** — click **View Logs** in Railway. If you see
"Communications link failure", the MySQL service is still starting. Railway
auto-restarts and it will succeed on the next attempt.

**Schema tables missing** — you forgot Step 4. Go to the MySQL Data tab and
run schema.sql.

**Want to update the code** — edit files, then:
```bash
git add . && git commit -m "update" && git push
```
Railway detects the push and redeploys automatically.

---

## Free tier limits (Railway Starter)

- 500 execution hours/month (enough for a thesis demo running 24/7 for ~20 days)
- 1 GB RAM per service
- 1 GB disk
- MySQL 1 GB storage
- All limits reset monthly; upgrade to Hobby ($5/month) for unlimited hours
