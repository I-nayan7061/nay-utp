# NAY UTP — Unified Threat Intelligence & Incident Response Platform

A cybersecurity intelligence platform that integrates fragmented security data, automates correlation across multi-source telemetry, and orchestrates incident response workflows.

Developed by **MIT School of Computing, MIT-ADT University · Group TY-CS-118**.

---

## 🚀 Deploying to Render (render.com)

This repository is pre-configured for **zero-configuration deployment** to Render using the included [`render.yaml`](render.yaml) blueprint.

### Option 1: Automatic Blueprint Deploy (Recommended)

1. Push this repository to **GitHub** or **GitLab**.
2. Log into your [Render Dashboard](https://dashboard.render.com).
3. Click **New +** > **Blueprint**.
4. Select your connected repository.
5. Render will automatically detect [`render.yaml`](render.yaml) and configure:
   - **Service Type:** Web Service (Node.js)
   - **Build Command:** `npm install`
   - **Start Command:** `npm start`
   - **Health Check Path:** `/healthz`
6. Click **Apply**. Your app will build and go live on an `onrender.com` URL within 1–2 minutes!

---

### Option 2: Manual Web Service Setup

If you prefer to configure manually on Render without Blueprint:

1. In Render Dashboard, click **New +** > **Web Service**.
2. Connect your GitHub repository.
3. Configure the following settings:
   - **Name:** `nay-utp` (or your preferred name)
   - **Runtime:** `Node`
   - **Build Command:** `npm install`
   - **Start Command:** `npm start`
   - **Plan:** `Free`
4. Under **Advanced**:
   - **Health Check Path:** `/healthz`
5. Click **Create Web Service**.

---

## 💻 Running Locally

### Option 1: One-Click (Windows)
Double-click `start-localhost.bat`. It will start the server and open your browser automatically.

### Option 2: Terminal
```bash
npm start
```
The server will start on [http://localhost:3000](http://localhost:3000).

---

## 🔑 Pre-configured Demo Accounts

| Role | Email Address | Password |
|---|---|---|
| **SOC Analyst** | `analyst@nayutp.com` | `Demo@1234` |
| **SOC Manager** | `manager@nayutp.com` | `Demo@1234` |
| **Security Admin** | `admin@nayutp.com` | `Demo@1234` |
| **CISO** | `ciso@nayutp.com` | `Demo@1234` |

---

## 📁 Project Structure

```
├── NAY/                         # Application source
│   ├── index.html               # Landing page & platform overview
│   ├── login.html               # Authentication & login
│   ├── register.html            # Account registration
│   ├── dashboard.html           # Unified security dashboard
│   └── assets/
│       ├── css/                 # Global & page-specific styles
│       └── js/                  # Modules (auth, incidents, correlation, etc.)
├── server.js                    # Production Node.js server (Render-ready)
├── render.yaml                  # Render Blueprint configuration
├── package.json                 # Node.js project & engine specifications
├── .gitignore                   # Git ignore rules
└── start-localhost.bat          # Windows one-click local launcher
```
