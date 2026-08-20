package main

import (
	"crypto/sha256"
	"html/template"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var encKey []byte
var templates *template.Template

func init() {
	keyEnv := os.Getenv("VAULT_ENCRYPTION_KEY")
	if keyEnv == "" {
		log.Fatal("VAULT_ENCRYPTION_KEY environment variable is required. Generate one with: openssl rand -hex 32")
	}
	hash := sha256.Sum256([]byte(keyEnv))
	encKey = hash[:]
}

func renderTemplate(w http.ResponseWriter, r *http.Request, tmpl string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["Now"] = time.Now()
	data["CSRFToken"] = getCSRFToken(r)
	err := templates.ExecuteTemplate(w, tmpl, data)
	if err != nil {
		http.Error(w, "Template error: "+err.Error(), http.StatusInternalServerError)
	}
}

func seedAdmin() {
	admin, err := getUserByUsername("admin")
	if err == nil && admin != nil {
		return
	}

	adminPass := os.Getenv("ADMIN_PASSWORD")
	if adminPass == "" {
		adminPass = "admin123"
	}
	blackcodePass := os.Getenv("ADMIN_BLACKCODE")
	if blackcodePass == "" {
		blackcodePass = "EMERGENCY2026"
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(adminPass), bcrypt.DefaultCost)
	if err != nil {
		log.Printf("Warning: could not hash admin password: %v", err)
		return
	}
	blackcodeHash, err := bcrypt.GenerateFromPassword([]byte(blackcodePass), bcrypt.DefaultCost)
	if err != nil {
		log.Printf("Warning: could not hash blackcode: %v", err)
		return
	}

	adminUser := &User{
		ID:            "00000000-0000-0000-0000-000000000001",
		Username:      "admin",
		PasswordHash:  string(hash),
		BlackcodeHash: string(blackcodeHash),
		Role:          "ADMIN",
		CreatedAt:     time.Now(),
	}
	insertUser(adminUser)

	privateTeam := &Team{
		ID:          "00000000-0000-0000-0000-000000000002",
		Name:        "Private",
		Description: "Personal vault - only visible to owner",
		IsPrivate:   true,
		Created:     time.Now(),
	}
	createTeam(privateTeam)
	createUserTeams(adminUser.ID, []string{privateTeam.ID})

	log.Println("Seeded admin user and Private team. Change default credentials immediately!")
}

func main() {
	connStr := os.Getenv("DATABASE_URL")
	if connStr == "" {
		connStr = "postgres://securevault:securevault@localhost:5432/securevault?sslmode=disable"
	}

	if err := initDB(connStr); err != nil {
		log.Printf("Warning: Could not connect to PostgreSQL: %v", err)
		log.Println("Starting without database - please configure DATABASE_URL")
	} else {
		log.Println("Connected to PostgreSQL")
		if err := createTables(); err != nil {
			log.Printf("Warning: Could not create tables: %v", err)
		} else {
			seedAdmin()
		}
	}

	templates = template.Must(template.New("").Funcs(template.FuncMap{
		"plus":  func(a, b int) int { return a + b },
		"minus": func(a, b int) int { return a - b },
		"daysUntil": daysUntil,
		"teamBadgeClass": func(name string) string {
			switch strings.ToLower(name) {
			case "red":
				return "badge-error"
			case "blue":
				return "badge-info"
			case "green":
				return "badge-success"
			case "yellow":
				return "badge-warning"
			default:
				return "badge-primary"
			}
		},
	}).ParseGlob("templates/*.html"))

	mux := http.NewServeMux()

	// Static files
	fs := http.FileServer(http.Dir("static"))
	mux.Handle("/static/", http.StripPrefix("/static/", fs))

	// Auth
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			LoginLimiter.Middleware(handleLogin)(w, r)
		} else {
			handleLoginPage(w, r)
		}
	})
	mux.HandleFunc("/admin-login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			LoginLimiter.Middleware(handleLogin)(w, r)
		} else {
			handleAdminLogin(w, r)
		}
	})
	mux.HandleFunc("/logout", handleLogout)

	// Dashboard
	mux.HandleFunc("/", handleIndex)

	// Entries
	mux.HandleFunc("/entries/new", handleEntryCreate)
	mux.HandleFunc("/entries/", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path == "/entries/" || path == "/entries" {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		parts := splitPath(path)
		if len(parts) < 2 {
			http.NotFound(w, r)
			return
		}
		if len(parts) == 3 && parts[2] == "edit" {
			if r.Method == http.MethodPost {
				csrfProtect(handleEntryPut)(w, r)
			} else {
				handleEntryEdit(w, r)
			}
			return
		}
		if len(parts) == 3 && parts[2] == "password" {
			handleEntryPassword(w, r)
			return
		}
		handleEntryView(w, r)
	})

	// Entry form actions (POST only)
	mux.HandleFunc("/entry/create", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			csrfProtect(handleEntryPost)(w, r)
		} else {
			http.Redirect(w, r, "/", http.StatusSeeOther)
		}
	})
	mux.HandleFunc("/entry/delete", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			csrfProtect(handleEntryDelete)(w, r)
		} else {
			http.Redirect(w, r, "/", http.StatusSeeOther)
		}
	})

	// Teams
	mux.HandleFunc("/manage-teams", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			csrfProtect(handleTeamPost)(w, r)
		} else {
			handleTeams(w, r)
		}
	})
	mux.HandleFunc("/teams/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			csrfProtect(handleTeamPut)(w, r)
		} else {
			http.Redirect(w, r, "/manage-teams", http.StatusSeeOther)
		}
	})
	mux.HandleFunc("/team/delete", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			csrfProtect(handleTeamDelete)(w, r)
		} else {
			http.Redirect(w, r, "/manage-teams", http.StatusSeeOther)
		}
	})

	// Users
	mux.HandleFunc("/manage-users", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			csrfProtect(handleUserPost)(w, r)
		} else {
			handleUsers(w, r)
		}
	})
	mux.HandleFunc("/users/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			csrfProtect(handleUserPut)(w, r)
		} else {
			http.Redirect(w, r, "/manage-users", http.StatusSeeOther)
		}
	})
	mux.HandleFunc("/user/delete", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			csrfProtect(handleUserDelete)(w, r)
		} else {
			http.Redirect(w, r, "/manage-users", http.StatusSeeOther)
		}
	})

	// Certificates
	mux.HandleFunc("/certificates", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			csrfProtect(handleCertPost)(w, r)
		} else {
			handleCertificates(w, r)
		}
	})
	mux.HandleFunc("/certificates/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			csrfProtect(handleCertPut)(w, r)
		} else {
			http.Redirect(w, r, "/certificates", http.StatusSeeOther)
		}
	})
	mux.HandleFunc("/cert/delete", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			csrfProtect(handleCertDelete)(w, r)
		} else {
			http.Redirect(w, r, "/certificates", http.StatusSeeOther)
		}
	})

	// Audit
	mux.HandleFunc("/audit-log", handleAudit)

	// Migration
	mux.HandleFunc("/migration", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			csrfProtect(handleMigrationImport)(w, r)
		} else {
			handleMigration(w, r)
		}
	})
	mux.HandleFunc("/migration/export", handleMigrationExport)

	// API
	mux.HandleFunc("/api/password", APILimiter.Middleware(handleAPIPassword))

	// Blackcode
	mux.HandleFunc("/blackcode/verify", csrfProtect(handleBlackcodeVerify))
	mux.HandleFunc("/blackcode/deactivate", csrfProtect(handleBlackcodeDeactivate))

	// Privacy
	mux.HandleFunc("/privacy", handlePrivacy)

	port := os.Getenv("PORT")
	if port == "" {
		port = "5043"
	}
	log.Printf("SecureVault starting on :%s", port)
	log.Fatal(http.ListenAndServe(":"+port, mux))
}

func splitPath(path string) []string {
	var parts []string
	current := ""
	for _, c := range path {
		if c == '/' {
			if current != "" {
				parts = append(parts, current)
			}
			current = ""
		} else {
			current += string(c)
		}
	}
	if current != "" {
		parts = append(parts, current)
	}
	return parts
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format("2006-01-02 15:04")
}

func formatDate(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format("2006-01-02")
}

func daysUntil(t time.Time) int {
	return int(time.Until(t).Hours() / 24)
}
