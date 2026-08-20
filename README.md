# SecureVault For Teams

Enterprise-grade secrets management application built with **Go** and **htmx**, featuring AES-256-GCM encryption, team-based access control, SSL/TLS certificate tracking, and compliance audit logging.

## Features

- **Password Vault** — Securely store and manage passwords with AES-256-GCM encryption
- **Team-Based Access Control** — Users only see entries belonging to their assigned teams
- **SSL/TLS Certificate Tracking** — Monitor certificate expiration with visual alerts
- **Compliance Audit Logging** — Track all actions with timestamps, user identity, and IP addresses
- **Data Migration** — Export/import vault data as JSON
- **Role-Based Authentication** — Admin and User roles with bcrypt password hashing
- **CSRF Protection** — Token-based CSRF protection on all forms
- **Rate Limiting** — Brute-force protection on login and API endpoints
- **Modern UI** — DaisyUI + Tailwind CSS with htmx for seamless interactions

## Tech Stack

| Component | Technology |
|-----------|------------|
| Backend | Go 1.22+ |
| Database | PostgreSQL (pgx driver) |
| Frontend | htmx + DaisyUI 4.12 + Tailwind CSS |
| Encryption | AES-256-GCM |
| Auth | Cookie-based sessions, bcrypt |

## Project Structure

```
SecureVaultForTeams-Go/
├── main.go              # Entry point, routes, template setup
├── models.go            # Data structures (User, Team, Entry, etc.)
├── crypto.go            # AES-256-GCM encryption/decryption
├── db.go                # PostgreSQL queries and schema
├── handlers.go          # HTTP handlers
├── sessions.go          # In-memory session store
├── csrf.go              # CSRF token generation and validation
├── ratelimit.go         # In-memory rate limiter
├── go.mod               # Go module definition
├── Dockerfile           # Multi-stage Docker build
├── docker-compose.yml   # Docker Compose setup
├── templates/           # HTML templates
├── static/              # CSS and JS
├── *_test.go            # Unit tests
└── README.md
```

## Prerequisites

- Go 1.22 or higher
- PostgreSQL database
- `psql` client (optional, for manual setup)

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/yourusername/SecureVaultForTeams.git
cd SecureVaultForTeams-Go
```

### 2. Set up PostgreSQL

```sql
-- Connect to PostgreSQL and create database
CREATE DATABASE securevault;
CREATE USER securevault WITH PASSWORD 'securevault';
GRANT ALL PRIVILEGES ON DATABASE securevault TO securevault;
```

### 3. Build and run

```bash
# Download dependencies
go mod tidy

# Build the binary (stripped for production)
go build -ldflags="-s -w" -o securevault .

# Generate encryption key
export VAULT_ENCRYPTION_KEY=$(openssl rand -hex 32)

# Run with database connection
DATABASE_URL="postgres://securevault:securevault@localhost:5432/securevault?sslmode=disable" ./securevault
```

The server starts on **port 5043** by default.

## Configuration

| Environment Variable | Default | Description |
|---------------------|---------|-------------|
| `DATABASE_URL` | `postgres://securevault:securevault@localhost:5432/securevault?sslmode=disable` | PostgreSQL connection string |
| `PORT` | `5043` | HTTP server port |
| `VAULT_ENCRYPTION_KEY` | **(required)** | AES-256 encryption key. Generate with: `openssl rand -hex 32` |
| `ADMIN_PASSWORD` | `admin123` | Initial admin password (only used on first run) |
| `ADMIN_BLACKCODE` | `EMERGENCY2026` | Initial blackcode (only used on first run) |

## Default Credentials

On first run, the application creates an admin user:

| Username | Password | Role |
|----------|----------|------|
| `admin` | `admin123` | ADMIN |

**⚠️ Change these credentials immediately in production!**

## Usage

### Dashboard
- View all password entries accessible to your teams
- Search entries by title, username, or URL
- Quick-copy passwords to clipboard

### Entry Management
- Create, edit, and soft-delete password entries
- Organize entries by category and team
- Secure password storage with AES-256-GCM encryption

### Team Management (Admin)
- Create and manage teams
- Assign users to teams
- Control access to vault entries

### Certificate Tracking
- Add SSL/TLS certificates to monitor
- Visual alerts for certificates expiring within 30 days
- Track certificate issuer, domain, and expiration dates

### Audit Log (Admin)
- View all system actions with timestamps
- Filter by user, action type, or entity
- Track IP addresses for security compliance

### Data Migration (Admin)
- Export all vault data as JSON
- Import data from JSON files
- Useful for backups or system migration

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/` | Dashboard (requires auth) |
| GET/POST | `/login` | User login |
| GET/POST | `/admin-login` | Admin login |
| GET | `/logout` | Destroy session |
| GET | `/entries/{id}` | View entry details |
| GET | `/entries/new` | Create entry form |
| GET/POST | `/entries/{id}/edit` | Edit entry |
| GET | `/api/password?id={id}` | Get decrypted password (JSON) |
| GET/POST | `/certificates` | Certificate management |
| GET | `/audit-log` | Audit log (admin) |
| GET/POST | `/migration` | Data migration (admin) |
| GET | `/migration/export` | Export data as JSON |

## Security Notes

- Passwords are encrypted with AES-256-GCM before database storage
- Session tokens are cryptographically random (32 bytes)
- All sessions use HTTP-only, Secure, SameSite=Lax cookies
- CSRF protection on all state-changing forms
- Rate limiting on login (10/min) and API (30/min)
- Team-based access ensures data isolation
- Audit logging tracks all CRUD operations

## Docker

```bash
# Generate encryption key
export VAULT_ENCRYPTION_KEY=$(openssl rand -hex 32)

# Start with Docker Compose
docker compose up -d

# Or build and run manually
docker build -t securevault .
docker run -e VAULT_ENCRYPTION_KEY=$VAULT_ENCRYPTION_KEY \
  -e DATABASE_URL="postgres://..." \
  -p 5043:5043 securevault
```

## Testing

```bash
# Run all tests
VAULT_ENCRYPTION_KEY=testkey go test -v ./...

# Run with race detector
VAULT_ENCRYPTION_KEY=testkey go test -race ./...

# Run with coverage
VAULT_ENCRYPTION_KEY=testkey go test -coverprofile=coverage.out ./...
go tool cover -html=coverage.out
```

## License

MIT License - see [LICENSE](LICENSE) for details.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.
