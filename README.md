# 🛡️ Content Moderation & Policy Review Studio
### Powered by Hive AI + Firebase Real-time Auth + Supabase Audit Logger

A professional web application for **content moderation**, **policy compliance**, and **malicious threat detection**, featuring **real-time Google/Gmail Authentication via Firebase** and **persistent moderation audit logs via Supabase**.

---

## 🌟 Architecture & Stack

```mermaid
flowchart TD
    User["User (Moderator / Creator)"] --> Auth["Firebase Authentication (Real-time Google Sign-In)"]
    Auth --> WebUI["Web UI (Inter, Tailwind CSS, TF.js)"]
    
    WebUI --> MediaTab["Media Review (Images & Videos)"]
    WebUI --> TextTab["Text Moderation (Live Threat Radar)"]
    WebUI --> CensorTab["Redaction & Auto-Blur Studio"]
    WebUI --> LogsTab["Supabase Audit Logs (History Table)"]
    
    MediaTab --> ServerProxy["Node.js Backend Proxy (server.js)"]
    TextTab --> ServerProxy
    
    ServerProxy --> HiveCloud["Hive AI API (https://api.thehive.ai/api/v2/task/sync)"]
    ServerProxy --> LocalCV["Local Policy Engine (YCrCb + NLP Patterns)"]
    
    WebUI -.->|Insert Audit Logs| Supabase["Supabase Database (moderation_logs table)"]
    Supabase -.->|Query Audit History| LogsTab
```

---

## 🔑 Cloud Integrations

### 1. Firebase Google Authentication (Real-time Gmail Login)
* **Real-time Session**: Uses `firebase.auth().onAuthStateChanged` to listen for session updates.
* **1-Click Google Sign-In**: Authenticates via `signInWithPopup(GoogleAuthProvider)` with automatic user profile (photo avatar, display name, and email).
* **Audit Binding**: Every scan performed is linked to the user's authenticated Gmail address.
* **Demo / Test Mode**: Includes an instant test account simulation if you want to test the workflow before creating a Firebase project.

### 2. Supabase Moderation Store
* **Audit History Table**: Records every media and text moderation check in real-time.
* **Schema Definition**:
  ```sql
  create table moderation_logs (
    id uuid default gen_random_uuid() primary key,
    user_id text,
    user_email text,
    asset_name text,
    asset_type text,
    safety_score int,
    threat_level text,
    violations jsonb,
    created_at timestamp with time zone default now()
  );

  -- Enable Row Level Security & Allow Operations
  alter table moderation_logs enable row level security;
  create policy "Allow all read and write" on moderation_logs for all using (true) with check (true);
  ```
* **Offline Fallback**: If Supabase credentials are not yet entered, logs gracefully fallback to local server persistence (`audit_logs.json`) without errors.

### 3. Hive AI API Integration
* **Server-Side Proxy**: Calls `https://api.thehive.ai/api/v2/task/sync` via [server.js](file:///c:/Users/perez/Desktop/IAS/server.js) to avoid CORS issues and protect your secret token.
* **Dual-Engine Precision**: If Hive key is offline or during zero-cost development, the local engine inspects assets immediately.

---

## 🚀 Setup & Launch

### 1. Configure Credentials
You can configure credentials either:
1. **Directly in the Web UI**: Click the **"Cloud Services"** button in the top navigation bar.
2. **Or in `.env`**: Copy `.env.example` to `.env`:
   ```env
   # Hive AI
   HIVE_API_KEY=YOUR_HIVE_TOKEN

   # Firebase (Firebase Console > Project Settings > Web App)
   FIREBASE_API_KEY=AIzaSy...
   FIREBASE_AUTH_DOMAIN=your-app.firebaseapp.com
   FIREBASE_PROJECT_ID=your-project-id
   FIREBASE_STORAGE_BUCKET=your-app.appspot.com
   FIREBASE_MESSAGING_SENDER_ID=123456789
   FIREBASE_APP_ID=1:...

   # Supabase (Supabase Dashboard > Project Settings > API)
   SUPABASE_URL=https://your-project.supabase.co
   SUPABASE_ANON_KEY=eyJhbGciOiJIUz...
   ```

### 2. Run the Application
```bash
node server.js
```
*Or double-click `start.bat` on Windows.*

Open your browser to:
```
http://localhost:3000
```

---

## 📡 REST API Reference

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/api/config/client` | `GET` | Delivers safe client credentials (Firebase & Supabase keys). |
| `/api/status` | `GET` | Health check and active service status. |
| `/api/logs` | `GET` / `POST` | Reads and appends moderation audit logs (server fallback). |
| `/api/moderate/media` | `POST` | Analyzes image/video assets via Hive AI and local CV. |
| `/api/moderate/text` | `POST` | Inspects text copy for threats, hate speech, and phishing. |
| `/api/hive/test` | `POST` | Verifies Hive AI API token. |
| `/api/samples` | `GET` | Workspace demo sample files. |
| `/api/sample/:id` | `GET` | Streams sample media binaries. |
