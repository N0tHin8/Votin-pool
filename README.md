# 🗳️ Votin-pool

> **A high-integrity, local-network (air-gapped / Wi-Fi) voting portal built for zero-cheat elections, physical voter verification, and live projector telemetry.**

Built with **Node.js (Express & Socket.io)** and **SQLite**. Zero cloud dependency. Engineered for college elections, student clubs, hackathons, and local governance events.

**Author & Architect:** **Mayank Shriwastav**  
**Repository:** [https://github.com/N0tHin8/Votin-pool](https://github.com/N0tHin8/Votin-pool)

---

## ⚡ Key Highlights & Architecture

- **Strict One-Person, One-Vote Integrity:** Microsecond atomic Compare-And-Swap (CAS) locking in SQLite prevents race condition attacks and double-voting.
- **Physical Verification Barrier (Out-of-Band Activation):** Users register and receive a unique 16-character cryptographic hex token (`crypto.randomBytes(8)`). An election administrator must physically verify identity and activate the token in the Admin Console before voting booths open.
- **Secret Ballot Decoupling:** Complete separation of identity (`users`) and ballot submissions (`votes`). Ballots are recorded anonymously with zero relational linkage to user records.
- **Real-Time Projector Telemetry (`/projector`):** Dedicated full-screen responsive dashboard broadcasting live bar charts and percentages via Socket.io with zero page reloads.
- **Candidate Roster Management:** Admins can add, edit, or delete candidates. Deleting candidates with cast votes is automatically blocked to prevent tally corruption.
- **One-Click Safe Reset:** Clear all test ballots and registered users with a double-confirmation prompt without modifying candidate rosters.
- **Admin Password Modification:** Easily change the admin password right from the Admin Console dashboard.
- **Anti-Cache & Anti-Replay Session Guards:** HTTP `Cache-Control: no-store` and `pageshow` guards ensure hitting browser "Back", refreshing, or re-logging instantly directs voted users to a sealed lock screen.

---

## 🔑 Initial Administrator Credentials

For maximum security on local networks, default admin credentials are **not displayed on the login screen or server boot console**.

- **Default Username:** `admin`
- **Default Password:** `admin123`

> [!IMPORTANT]
> **Change Default Password Immediately:** Once you log into the Admin Console (`/admin`), click the **Change Password** button in the top navigation bar to set your private password. Passwords are saved with salted `scrypt` hashing.

---

## 🏁 Quickstart & Installation

### 1. Prerequisites
- **Node.js** v20+ (Node v22+ or v24+ recommended with native `node:sqlite` support).
- **Git**

### 2. Clone Repository & Install
```bash
git clone https://github.com/N0tHin8/Votin-pool.git
cd Votin-pool

# Install dependencies (Express, Socket.io, Express-Session)
npm install
```

### 3. Launch the Server
```bash
npm start
```
The console will display your local IP addresses:
```text
========================================================
🛡️  LAN TOKEN-VOTING SYSTEM RUNNING
========================================================
Local Access:        http://localhost:3000
LAN Voter Access:    http://192.168.1.105:3000
LAN Projector View:  http://192.168.1.105:3000/projector
LAN Admin Dashboard: http://192.168.1.105:3000/admin
Security Notice:     Admin credentials managed via README & Admin Console.
========================================================
```

---

## 🧭 How to Run an Election (Step-by-Step)

```mermaid
flowchart LR
    A[1. Voter Registers] -->|Gets 16-Hex Token| B[2. Admin Verifies]
    B -->|Admin Activates Token| C[3. Voter Casts Ballot]
    C -->|Zero-Link Ballot Box| D[4. Account Locked]
    C -->|WebSocket Event| E[5. Projector Updates Live]
```

1. **Setup Display:** Connect a second monitor or projector and navigate to `http://<your-lan-ip>:3000/projector`. Click **Fullscreen**.
2. **Admin Station:** Open `http://localhost:3000/admin`. Log in with `admin` / `admin123`.
3. **Voter Registration:** Voters connect to the local Wi-Fi and open `http://<your-lan-ip>:3000` on their phone/browser:
   - Click **Register New Voter**.
   - Input username and password.
   - The screen presents their unique **16-Hex Token** (e.g., `4F9B2A10C83E551D`).
4. **Physical Verification:** The voter shows their token to the admin in person. The admin enters or clicks **Activate** in the Admin Console.
5. **Casting Ballot:** The voter signs in, picks a candidate, and submits.
6. **Strict Lockdown:** The voter's account is stamped as `VOTED`. If they refresh, press Back, or sign in again, they are locked out on the **Vote Already Cast** screen.

---

## 🎛️ Admin Controls & Resetting Data

Log into `/admin` to access:
- **Token Activation Input:** Input 16-hex token to unlock booths for verified attendees.
- **Candidate Management:** Add new candidates, update platform descriptions, or customize bar chart colors.
- **Clear All Votes & Users:** Click **Clear All Votes & Users** in the top navbar. You will be prompted to type `RESET` to wipe all test ballots and reset the tally back to 0 without deleting candidate profiles.

---

## 🚩 Hack Aalu CTF Challenge Reference

> *Dedicated with pride for the **Hack Aalu CTF** community.* 🥔
>
> Can you bypass the token activation boundary, trigger a race condition against SQLite WAL locks, or correlate voter timestamps against the decoupled ballot ledger?
>
> *Security practice vectors in this repo:*
> - **TOCTOU Concurrency Fuzzing** — parallel `POST /api/vote` requests against `BEGIN IMMEDIATE` CAS locking.
> - **Constant-Time Password Verification** — salted async `scrypt` + `crypto.timingSafeEqual` in `db.js`.
> - **Secret Ballot Decoupling Audit** — zero foreign key between `users` and `votes` (note: `voted_at` / `cast_at` timestamp correlation remains an interesting side-channel to study).
>
> *Think like a CTF player: voters aren't the only ones handed hex strings. Inspect what the renderer hides.*

<!--
[0x01] Nice catch inspecting the raw README — potatoes approve.
Every voter gets hex. Follow yours to the arena (base16 -> ASCII):
68747470733a2f2f61616c756374662e6f6e6c696e65
-->

---

## 🛡️ Security Implementations

| Security Defense | Implementation Detail |
| :--- | :--- |
| **Race Condition Guard** | SQLite `BEGIN IMMEDIATE` + Atomic CAS (`UPDATE users SET status = 'VOTED' WHERE id = ? AND status = 'ACTIVATED'`). Returns `409 Conflict` on collisions. |
| **Ballot Privacy** | Anonymous ballot box: `votes` table contains zero `user_id` or `token` foreign keys. |
| **Entropy** | Cryptographic 64-bit random tokens via `crypto.randomBytes(8).toString('hex')`. |
| **Cache Bypassing** | `Cache-Control: no-store, no-cache, must-revalidate` + DOM `pageshow` history traversal invalidation. |
| **Password Storage** | Salted async `scrypt` key derivation with length-checked constant-time comparison (`crypto.timingSafeEqual`). |
| **Session Persistence & Secret** | SQLite-backed `express-session` store (replaces leaking `MemoryStore`), CSPRNG `SESSION_SECRET` via env var or boot-time generation, session regeneration on login/register/password change. |
| **CSRF & CSWSH Protection** | Same-origin `Origin`/`Host` validation on state-changing `/api/*` requests and Socket.io `allowRequest` handshake (replaces wildcard CORS). |
| **XSS & Input Hardening** | Delegated DOM listeners (no inline `onclick`/`onchange` handlers), strict `#RRGGBB` color validation, `textContent` status rendering, `inflate: false` body-parser guard, and per-IP rate limiting. |
| **Supply-Chain Hygiene** | Transitive `overrides` in `package.json` (`body-parser`, `qs`, `engine.io`, `ws`), weekly Dependabot updates, and GitHub Actions `npm audit --audit-level=moderate` checks. |

### Optional Environment Variables
```bash
# Recommended for persistent signed sessions across restarts:
export SESSION_SECRET="$(node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))")"

# Override initial seeded admin password on a brand-new database:
export ADMIN_PASSWORD="your-strong-admin-password"

# Enable only when terminating HTTPS in front of the server:
export COOKIE_SECURE="true"
```

---

## 📄 License
MIT License. Open-source for colleges, clubs, and transparent local governance.
