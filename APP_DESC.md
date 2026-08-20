# SecureVault For Teams — Opis Aplikacije

Enterprise-grade secrets management application built with **Go** and **htmx**, featuring AES-256-GCM encryption, team-based access control, SSL/TLS certificate tracking, and compliance audit logging.

## Features

- **Password Vault** — Securely store and manage passwords with AES-256-GCM encryption
- **Team-Based Access Control** — Users only see entries belonging to their assigned teams
- **SSL/TLS Certificate Tracking** — Monitor certificate expiration with visual alerts
- **Compliance Audit Logging** — Track all actions with timestamps, user identity, and IP addresses
- **Data Migration** — Export/import vault data as JSON
- **Role-Based Authentication** — Admin and User roles with bcrypt password hashing
- **Private Vault** — Personal secure storage visible only to owner
- **Blackcode Emergency Access** — Master access for legal/emergency situations
- **Modern UI** — DaisyUI + Tailwind CSS with htmx for seamless interactions

---

## Tech Stack

| Component | Technology |
|-----------|------------|
| Backend | Go 1.22+ |
| Database | PostgreSQL (pgx driver) |
| Frontend | htmx + DaisyUI 4.12 + Tailwind CSS |
| Encryption | AES-256-GCM |
| Auth | Cookie-based sessions, bcrypt |

---

## Footer — Dinamična letnica

Vsi template-i prikazujejo dinamično letnico:
```
SecureVault For Teams — Enterprise Secrets Management 2026
```

---

## Team Badge Barve

Barva badge-a se samodejno prilagodi imenu teama:

| Team Name | Barva | DaisyUI Class |
|-----------|-------|---------------|
| Red | 🔴 Rdeča | `badge-error` |
| Blue | 🔵 Modra | `badge-info` |
| Green | 🟢 Zelena | `badge-success` |
| Yellow | 🟡 Rumena | `badge-warning` |
| Other | 🔵 Navadna | `badge-primary` |

---

## Private Team Logika

### Pravila
- **"Private" team** — avtomatsko ustvarjen za vsakega usera ob prijavi
- **Lastnik** vidi svoje Private vnose polno (geslo, vse podatke)
- **Admin (brez Blackcode)** — NE vidi tujih Private vnosov (sploh ne ve, da obstajajo)
- **Admin (z Blackcode)** — vidi VSE vključno z vsemi Private vnosi
- **Drugi uporabniki** ne vidijo ničesar od tujih Private vnosov
- **Private team se ne sme izbrisati** (zaščiten)
- **Private team** — admin lahko spremi samo opis (ne imena)

### Kdo vidi kaj
| Scenario | Dostop |
|----------|--------|
| USER → svoj Private | ✅ Polno |
| USER → tuj Private | ❌ 404 |
| USER → team entry (svoj team) | ✅ Polno |
| USER → team entry (tuj team) | ❌ Ni v query rezultatu |
| ADMIN → katerikoli team entry | ✅ Polno |
| ADMIN → tuj Private (brez blackcode) | ❌ Ni v query rezultatu |
| ADMIN → tuj Private (z blackcode) | ✅ Polno (vključno z geslom) |
| ADMIN → svoj Private | ✅ Polno |

---

## Blackcode — Emergency Access

### Namem
Blackcode je Emergency Master Access mehanizem, ki omogoča adminu dostop do VSEH vnosov (vključno z Private) v primerih:
- Smrt uporabnika
- Pravna zahteva
- Višja sila (emergency)
- Compliance pregledi

### Implementacija
- **Shranjen:** bcrypt hash v PostgreSQL (users table)
- **Zaenkrat:** statična koda (v prihodnosti: MFA - Microsoft/Google Authenticator)
- **Default blackcode:** `EMERGENCY2026`
- **Logiranje:** vsaka aktivacija in deaktivacija se zabeleži v audit log

### UI
- **Gumb:** "🔐 Blackcode" v navbar (samo za ADMIN role)
- **Modal:** Za vnos blackcode z opozorilom o namenu
- **Badge:** "⚡ Blackcode Active" ko je aktiviran
- **Deactivate:** Gumb za deaktivacijo (vrne običajni dostop)

### Varnostna pravila
- Samo ADMIN lahko aktivira Blackcode
- Blackcode velja samo za trenutno sejo (ob odjavi se deaktivira)
- Vse aktivacije so logirane v audit trail
- V bazi je shranjen bcrypt hash, ne plaintext

---

## Access Rules

| Kdo | Kaj vidi |
|-----|----------|
| USER | Svoj Private + vnose teamov katerih je član |
| ADMIN (brez blackcode) | Vse team vnose + svoj Private |
| ADMIN (z blackcode) | **VSE** vključno z vsemi Private vnosi |

---

## Privzeti Podatki

| User | Geslo | Vloga | Blackcode |
|------|-------|-------|-----------|
| `admin` | `admin123` | ADMIN | `EMERGENCY2026` |

**⚠️ Te podatke takoj zamenjajte v produkcijskem okolju!**

---

## Konfiguracija

| Okoljska spremenljivka | Privzeta vrednost | Opis |
|------------------------|-------------------|------|
| `DATABASE_URL` | `postgres://securevault:securevault@localhost:5432/securevault?sslmode=disable` | PostgreSQL connection string |
| `PORT` | `5043` | HTTP server port |
| `VAULT_ENCRYPTION_KEY` | `SecureVaultDefaultKey2026!DoNotUseInProd` | AES-256 encryption key |

---

## Zagon

```bash
# 1. Zaženi PostgreSQL
sudo systemctl start postgresql

# 2. Ustvari bazo
sudo -u postgres psql -c "CREATE DATABASE securevault;"
sudo -u postgres psql -c "CREATE USER securevault WITH PASSWORD 'securevault';"
sudo -u postgres psql -c "GRANT ALL PRIVILEGES ON DATABASE securevault TO securevault;"

# 3. Zaženi aplikacijo
cd SecureVaultForTeams-Go
DATABASE_URL="postgres://securevault:securevault@localhost:5432/securevault?sslmode=disable" ./securevault

# 4. Odpri brskalnik
# http://localhost:5043
```

---

## API Endpoints

| Method | Endpoint | Opis |
|--------|----------|------|
| GET | `/` | Dashboard (zahteva prijavo) |
| GET/POST | `/login` | User login |
| GET/POST | `/admin-login` | Admin login |
| GET | `/logout` | Odjava |
| GET | `/entries/{id}` | Ogled vnosa |
| GET | `/entries/new` | Forma za nov vnos |
| GET/POST | `/entries/{id}/edit` | Urejanje vnosa |
| GET | `/api/password?id={id}` | Pridobi dešifrirano geslo (JSON) |
| GET/POST | `/certificates` | Upravljanje certifikatov |
| GET | `/audit-log` | Audit log (admin) |
| GET/POST | `/migration` | Data migration (admin) |
| GET | `/migration/export` | Izvoz podatkov kot JSON |
| POST | `/blackcode/verify` | Aktivacija Blackcode |
| GET | `/blackcode/deactivate` | Deaktivacija Blackcode |

---

## Variantske Opombe

- Gesla so šifrirana z AES-256-GCM pred shranjevanjem v bazo
- Session tokeni so kriptografsko naključni (32 bajti)
- Vse seje uporabljajo HTTP-only cookies
- Audit log zabeleži vse CRUD operacije
- Team-based access zagotavlja izolacijo podatkov
