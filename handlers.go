package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

func getSession(r *http.Request) *Session {
	cookie, err := r.Cookie("session")
	if err != nil {
		return nil
	}
	return GlobalSessionStore.Get(cookie.Value)
}

func mustLogin(w http.ResponseWriter, r *http.Request) *Session {
	sess := getSession(r)
	if sess == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return nil
	}
	return sess
}

func getIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.Split(xff, ",")[0]
	}
	if xri := r.Header.Get("X-Real-IP"); xri != "" {
		return xri
	}
	return r.RemoteAddr
}

// Auth handlers
func handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if getSession(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	renderTemplate(w, r, "login.html", map[string]any{"Title": "Login"})
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username")
	password := r.FormValue("password")
	user, err := getUserByUsername(username)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)) != nil {
		http.Redirect(w, r, "/login?error=1", http.StatusSeeOther)
		return
	}
	
	// Ensure user has Private team
	ensureUserHasPrivateTeam(user.ID, user.Username)
	
	teamIDs := make([]string, len(user.Teams))
	for i, t := range user.Teams {
		teamIDs[i] = t.ID
	}
	token := GlobalSessionStore.Create(user.ID, user.Username, user.Role, teamIDs)
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func handleAdminLogin(w http.ResponseWriter, r *http.Request) {
	renderTemplate(w, r, "admin-login.html", map[string]any{"Title": "Admin Login"})
}

func handleLogout(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("session")
	if err == nil {
		GlobalSessionStore.Delete(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// Dashboard
func handleIndex(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil {
		return
	}
	user, _ := getUserByUsername(sess.Username)
	query := r.URL.Query().Get("q")
	var entries []Entry
	var err error
	if query != "" {
		entries, err = searchEntries(user, query, sess.BlackcodeVerified)
	} else {
		entries, err = getAllEntries(user, sess.BlackcodeVerified)
	}
	if err != nil {
		entries = []Entry{}
	}
	teams, _ := getAllTeams()
	renderTemplate(w, r, "index.html", map[string]any{
		"Title":            "Dashboard",
		"User":             user,
		"Entries":          entries,
		"Teams":            teams,
		"Query":            query,
		"Search":           query != "",
		"Categories":       Categories,
		"BlackcodeVerified": sess.BlackcodeVerified,
	})
}

// Entry handlers
func handleEntryView(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/entries/")
	entry, err := getEntryByID(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	
	// Check Private team access
	if isPrivateTeamID(entry.TeamID) {
		if entry.CreatedBy != sess.Username && !sess.BlackcodeVerified {
			http.NotFound(w, r)
			return
		}
	}
	
	user, _ := getUserByUsername(sess.Username)
	teams, _ := getAllTeams()
	renderTemplate(w, r, "entry-view.html", map[string]any{
		"Title": entry.Title,
		"Entry": entry,
		"User":  user,
		"Teams": teams,
	})
}

func handleEntryCreate(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil {
		return
	}
	user, _ := getUserByUsername(sess.Username)
	teams, _ := getAllTeams()
	renderTemplate(w, r, "entry-create.html", map[string]any{
		"Title":      "Create Entry",
		"User":       user,
		"Teams":      teams,
		"Categories": Categories,
	})
}

func handleEntryEdit(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/entries/")
	id = strings.TrimSuffix(id, "/edit")
	entry, err := getEntryByID(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	user, _ := getUserByUsername(sess.Username)
	teams, _ := getAllTeams()
	renderTemplate(w, r, "entry-edit.html", map[string]any{
		"Title":      "Edit " + entry.Title,
		"Entry":      entry,
		"User":       user,
		"Teams":      teams,
		"Categories": Categories,
	})
}

func handleEntryPost(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil {
		return
	}
	teamID := r.FormValue("team_id")
	plainPassword := r.FormValue("password")

	encPassword := ""
	var encErr error
	if plainPassword != "" && len(encKey) > 0 {
		encPassword, encErr = encryptAES(plainPassword, encKey)
		if encErr != nil {
			encPassword = ""
		}
	}

	entry := &Entry{
		ID:                uuid.New().String(),
		Title:             r.FormValue("title"),
		Username:          r.FormValue("username"),
		EncryptedPassword: encPassword,
		URL:               r.FormValue("url"),
		Notes:             r.FormValue("notes"),
		Category:          r.FormValue("category"),
		TeamID:            teamID,
		CreatedBy:         sess.Username,
		CreatedAt:         time.Now(),
		UpdatedAt:         time.Now(),
		Type:              "PASSWORD",
		Deleted:           false,
	}
	if entry.Category == "" {
		entry.Category = "General"
	}
	if err := insertEntry(entry); err != nil {
		http.Error(w, "Failed to create entry", http.StatusInternalServerError)
		return
	}
	logAudit("CREATE", "entry", entry.ID, sess.UserID, sess.Username, teamID, "Created entry: "+entry.Title, getIP(r))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func handleEntryPut(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/entries/")
	id = strings.TrimSuffix(id, "")
	entry, err := getEntryByID(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	entry.Title = r.FormValue("title")
	entry.Username = r.FormValue("username")
	entry.URL = r.FormValue("url")
	entry.Notes = r.FormValue("notes")
	entry.Category = r.FormValue("category")
	entry.UpdatedAt = time.Now()
	if entry.Category == "" {
		entry.Category = "General"
	}

	plainPassword := r.FormValue("password")
	if plainPassword != "" && len(encKey) > 0 {
		enc, err := encryptAES(plainPassword, encKey)
		if err == nil {
			updateEntryPassword(id, enc)
		}
	}

	updateEntry(entry)
	logAudit("UPDATE", "entry", id, sess.UserID, sess.Username, entry.TeamID, "Updated entry: "+entry.Title, getIP(r))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func handleEntryDelete(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil {
		return
	}
	id := r.FormValue("id")
	entry, err := getEntryByID(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	softDeleteEntry(id)
	logAudit("DELETE", "entry", id, sess.UserID, sess.Username, entry.TeamID, "Deleted entry: "+entry.Title, getIP(r))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func handleEntryPassword(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil {
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/entries/"), "/")
	if len(parts) < 2 {
		http.NotFound(w, r)
		return
	}
	id := parts[0]
	entry, err := getEntryByID(id)
	if err != nil || entry.EncryptedPassword == "" {
		http.Error(w, "No password stored", http.StatusNotFound)
		return
	}
	
	// Check Private team access
	if isPrivateTeamID(entry.TeamID) {
		if entry.CreatedBy != sess.Username && !sess.BlackcodeVerified {
			http.Error(w, "Access denied", http.StatusForbidden)
			return
		}
	}
	
	plain, err := decryptAES(entry.EncryptedPassword, encKey)
	if err != nil {
		http.Error(w, "Decryption failed", http.StatusInternalServerError)
		return
	}
	logAudit("READ_PASSWORD", "entry", id, sess.UserID, sess.Username, entry.TeamID, "Viewed password: "+entry.Title, getIP(r))
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(plain))
}

// Team handlers
func handleTeams(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil || sess.Role != "ADMIN" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	user, _ := getUserByUsername(sess.Username)
	teams, _ := getAllTeams()
	users, _ := getAllUsers()
	renderTemplate(w, r, "teams.html", map[string]any{
		"Title": "Manage Teams",
		"User":  user,
		"Teams": teams,
		"Users": users,
	})
}

func handleTeamPost(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil || sess.Role != "ADMIN" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	team := &Team{
		ID:          uuid.New().String(),
		Name:        r.FormValue("name"),
		Description: r.FormValue("description"),
		Created:     time.Now(),
	}
	if err := createTeam(team); err != nil {
		http.Error(w, "Failed to create team", http.StatusInternalServerError)
		return
	}
	logAudit("CREATE", "team", team.ID, sess.UserID, sess.Username, team.ID, "Created team: "+team.Name, getIP(r))
	http.Redirect(w, r, "/manage-teams", http.StatusSeeOther)
}

func handleTeamPut(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil || sess.Role != "ADMIN" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/teams/")
	team := &Team{ID: id, Name: r.FormValue("name"), Description: r.FormValue("description")}
	updateTeam(team)
	logAudit("UPDATE", "team", id, sess.UserID, sess.Username, id, "Updated team: "+team.Name, getIP(r))
	http.Redirect(w, r, "/manage-teams", http.StatusSeeOther)
}

func handleTeamDelete(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil || sess.Role != "ADMIN" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	id := r.FormValue("id")
	
	// Prevent deleting Private team
	team, _ := getTeamByID(id)
	if team != nil && team.IsPrivate {
		http.Error(w, "Cannot delete Private team", http.StatusForbidden)
		return
	}
	
	deleteTeamCascade(id)
	logAudit("DELETE", "team", id, sess.UserID, sess.Username, id, "Deleted team: "+team.Name, getIP(r))
	http.Redirect(w, r, "/manage-teams", http.StatusSeeOther)
}

// User management handlers
func handleUsers(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil || sess.Role != "ADMIN" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	user, _ := getUserByUsername(sess.Username)
	users, _ := getAllUsers()
	teams, _ := getAllTeams()
	renderTemplate(w, r, "users.html", map[string]any{
		"Title": "Manage Users",
		"User":  user,
		"Users": users,
		"Teams": teams,
	})
}

func handleUserPost(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil || sess.Role != "ADMIN" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	username := r.FormValue("username")
	password := r.FormValue("password")
	role := r.FormValue("role")
	if role == "" {
		role = "USER"
	}
	if usernameExists(username) {
		http.Error(w, "Username already exists", http.StatusBadRequest)
		return
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	user := &User{
		ID:           uuid.New().String(),
		Username:     username,
		PasswordHash: string(hash),
		Role:         role,
		CreatedAt:    time.Now(),
	}
	if err := insertUser(user); err != nil {
		http.Error(w, "Failed to create user", http.StatusInternalServerError)
		return
	}
	createUserTeams(user.ID, r.Form["team_ids"])
	logAudit("CREATE", "user", user.ID, sess.UserID, sess.Username, "", "Created user: "+username, getIP(r))
	http.Redirect(w, r, "/manage-users", http.StatusSeeOther)
}

func handleUserPut(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil || sess.Role != "ADMIN" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/users/")
	username := r.FormValue("username")
	role := r.FormValue("role")
	if role == "" {
		role = "USER"
	}

	password := r.FormValue("password")
	user := &User{ID: id, Username: username, Role: role}
	if password != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			http.Error(w, "Failed to hash password", http.StatusInternalServerError)
			return
		}
		user.PasswordHash = string(hash)
	} else {
		existing, err := getUserByID(id)
		if err != nil {
			http.Error(w, "User not found", http.StatusNotFound)
			return
		}
		user.PasswordHash = existing.PasswordHash
	}
	updateUser(user)
	createUserTeams(id, r.Form["team_ids"])
	logAudit("UPDATE", "user", id, sess.UserID, sess.Username, "", "Updated user: "+username, getIP(r))
	http.Redirect(w, r, "/manage-users", http.StatusSeeOther)
}

func handleUserDelete(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil || sess.Role != "ADMIN" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	id := r.FormValue("id")
	user, _ := getUserByUsername(sess.Username)
	if user != nil && user.ID == id {
		http.Error(w, "Cannot delete yourself", http.StatusBadRequest)
		return
	}
	deleteUser(id)
	logAudit("DELETE", "user", id, sess.UserID, sess.Username, "", "Deleted user: "+id, getIP(r))
	http.Redirect(w, r, "/manage-users", http.StatusSeeOther)
}

// Certificate handlers
func handleCertificates(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil {
		return
	}
	user, _ := getUserByUsername(sess.Username)
	certs, _ := getAllCertificates(user)
	expiringSoon, _ := getExpiringSoonCertificates(30)
	teams, _ := getAllTeams()
	renderTemplate(w, r, "certificates.html", map[string]any{
		"Title":       "Certificates",
		"User":        user,
		"Certificates": certs,
		"ExpiringSoon": expiringSoon,
		"Teams":       teams,
	})
}

func handleCertPost(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil {
		return
	}
	issuedAt, _ := time.Parse("2006-01-02", r.FormValue("issued_at"))
	expiresAt, _ := time.Parse("2006-01-02", r.FormValue("expires_at"))
	cert := &Certificate{
		ID:           uuid.New().String(),
		Name:         r.FormValue("name"),
		Domain:       r.FormValue("domain"),
		Issuer:       r.FormValue("issuer"),
		SerialNumber: r.FormValue("serial_number"),
		IssuedAt:     issuedAt,
		ExpiresAt:    expiresAt,
		TeamID:       r.FormValue("team_id"),
		CreatedBy:    sess.Username,
		CreatedAt:    time.Now(),
	}
	insertCertificate(cert)
	logAudit("CREATE", "certificate", cert.ID, sess.UserID, sess.Username, cert.TeamID, "Created certificate: "+cert.Name, getIP(r))
	http.Redirect(w, r, "/certificates", http.StatusSeeOther)
}

func handleCertPut(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/certificates/")
	issuedAt, _ := time.Parse("2006-01-02", r.FormValue("issued_at"))
	expiresAt, _ := time.Parse("2006-01-02", r.FormValue("expires_at"))
	cert := &Certificate{
		ID:           id,
		Name:         r.FormValue("name"),
		Domain:       r.FormValue("domain"),
		Issuer:       r.FormValue("issuer"),
		SerialNumber: r.FormValue("serial_number"),
		IssuedAt:     issuedAt,
		ExpiresAt:    expiresAt,
		TeamID:       r.FormValue("team_id"),
	}
	updateCertificate(cert)
	logAudit("UPDATE", "certificate", id, sess.UserID, sess.Username, cert.TeamID, "Updated certificate: "+cert.Name, getIP(r))
	http.Redirect(w, r, "/certificates", http.StatusSeeOther)
}

func handleCertDelete(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil {
		return
	}
	id := r.FormValue("id")
	deleteCertificate(id)
	logAudit("DELETE", "certificate", id, sess.UserID, sess.Username, "", "Deleted certificate: "+id, getIP(r))
	http.Redirect(w, r, "/certificates", http.StatusSeeOther)
}

// Audit log handler
func handleAudit(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil || sess.Role != "ADMIN" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	user, _ := getUserByUsername(sess.Username)
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 0 {
		page = 0
	}
	logs, total, _ := getAuditLogs(page, 20)
	totalPages := (total + 19) / 20
	renderTemplate(w, r, "audit.html", map[string]any{
		"Title":      "Audit Log",
		"User":       user,
		"Logs":       logs,
		"Page":       page,
		"TotalPages": totalPages,
		"Total":      total,
	})
}

// Migration handlers
func handleMigration(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil || sess.Role != "ADMIN" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	user, _ := getUserByUsername(sess.Username)
	renderTemplate(w, r, "migration.html", map[string]any{
		"Title": "Data Migration",
		"User":  user,
	})
}

func handleMigrationExport(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil || sess.Role != "ADMIN" {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	data, _ := exportAllData()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", "attachment; filename=securevault-export.json")
	json.NewEncoder(w).Encode(data)
	logAudit("EXPORT", "migration", "", sess.UserID, sess.Username, "", "Exported all data", getIP(r))
}

func handleMigrationImport(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil || sess.Role != "ADMIN" {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	var data struct {
		Teams   []Team   `json:"teams"`
		Users   []User   `json:"users"`
		Entries []Entry  `json:"entries"`
	}
	if err := json.NewDecoder(r.Body).Decode(&data); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}
	for _, t := range data.Teams {
		createTeam(&t)
	}
	for _, u := range data.Users {
		u.CreatedAt = time.Now()
		if err := insertUser(&u); err == nil {
			createUserTeams(u.ID, r.Form["team_ids"])
		}
	}
	for _, e := range data.Entries {
		e.CreatedAt = time.Now()
		e.UpdatedAt = time.Now()
		insertEntry(&e)
	}
	logAudit("IMPORT", "migration", "", sess.UserID, sess.Username, "", fmt.Sprintf("Imported %d teams, %d users, %d entries", len(data.Teams), len(data.Users), len(data.Entries)), getIP(r))
	http.Redirect(w, r, "/migration", http.StatusSeeOther)
}

// API: get password
func handleAPIPassword(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r)
	if sess == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	id := r.URL.Query().Get("id")
	entry, err := getEntryByID(id)
	if err != nil || entry.EncryptedPassword == "" {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	// Check team-based access
	if isPrivateTeamID(entry.TeamID) {
		if entry.CreatedBy != sess.Username && !sess.BlackcodeVerified {
			http.Error(w, "Access denied", http.StatusForbidden)
			return
		}
	} else if !sess.BlackcodeVerified {
		entryBelongsToTeam := false
		for _, teamID := range sess.TeamIDs {
			if teamID == entry.TeamID {
				entryBelongsToTeam = true
				break
			}
		}
		if !entryBelongsToTeam && sess.Role != "ADMIN" {
			http.Error(w, "Access denied", http.StatusForbidden)
			return
		}
	}

	plain, err := decryptAES(entry.EncryptedPassword, encKey)
	if err != nil {
		http.Error(w, "Decryption failed", http.StatusInternalServerError)
		return
	}
	logAudit("READ_PASSWORD", "entry", id, sess.UserID, sess.Username, entry.TeamID, "API password view: "+entry.Title, getIP(r))
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"password": plain})
}

// Privacy
func handlePrivacy(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r)
	user := (*User)(nil)
	if sess != nil {
		user, _ = getUserByUsername(sess.Username)
	}
	renderTemplate(w, r, "privacy.html", map[string]any{"Title": "Privacy Policy", "User": user})
}

// Blackcode handlers
func handleBlackcodeVerify(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil || sess.Role != "ADMIN" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	
	blackcode := r.FormValue("blackcode")
	if !verifyBlackcode(blackcode) {
		http.Redirect(w, r, "/?blackcode_error=1", http.StatusSeeOther)
		return
	}
	
	// Set blackcode verified in session
	cookie, err := r.Cookie("session")
	if err == nil {
		GlobalSessionStore.SetBlackcodeVerified(cookie.Value, true)
	}
	
	logAudit("BLACKCODE_ACTIVATED", "system", "", sess.UserID, sess.Username, "", "Admin activated Blackcode emergency access", getIP(r))
	http.Redirect(w, r, "/?blackcode_active=1", http.StatusSeeOther)
}

func handleBlackcodeDeactivate(w http.ResponseWriter, r *http.Request) {
	sess := mustLogin(w, r)
	if sess == nil || sess.Role != "ADMIN" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	
	cookie, err := r.Cookie("session")
	if err == nil {
		GlobalSessionStore.SetBlackcodeVerified(cookie.Value, false)
	}
	
	logAudit("BLACKCODE_DEACTIVATED", "system", "", sess.UserID, sess.Username, "", "Admin deactivated Blackcode access", getIP(r))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
