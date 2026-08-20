package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

var db *pgxpool.Pool

func initDB(connStr string) error {
	var err error
	db, err = pgxpool.New(context.Background(), connStr)
	if err != nil {
		return fmt.Errorf("unable to create connection pool: %w", err)
	}
	return db.Ping(context.Background())
}

func createTables() error {
	_, err := db.Exec(context.Background(), `
		CREATE TABLE IF NOT EXISTS users (
			id VARCHAR(36) PRIMARY KEY,
			username VARCHAR(255) UNIQUE NOT NULL,
			password_hash VARCHAR(255) NOT NULL,
			role VARCHAR(10) DEFAULT 'USER',
			blackcode_hash VARCHAR(255) DEFAULT '',
			created_at TIMESTAMP DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS teams (
			id VARCHAR(36) PRIMARY KEY,
			name VARCHAR(255) UNIQUE NOT NULL,
			description TEXT DEFAULT '',
			is_private BOOLEAN DEFAULT FALSE,
			created TIMESTAMP DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS user_teams (
			user_id VARCHAR(36) REFERENCES users(id) ON DELETE CASCADE,
			team_id VARCHAR(36) REFERENCES teams(id) ON DELETE CASCADE,
			PRIMARY KEY (user_id, team_id)
		);
		CREATE TABLE IF NOT EXISTS entries (
			id VARCHAR(36) PRIMARY KEY,
			title VARCHAR(255) NOT NULL,
			username VARCHAR(255) DEFAULT '',
			encrypted_password TEXT DEFAULT '',
			url VARCHAR(500) DEFAULT '',
			notes TEXT DEFAULT '',
			category VARCHAR(100) DEFAULT 'General',
			team_id VARCHAR(36) REFERENCES teams(id),
			created_by VARCHAR(255) DEFAULT '',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW(),
			type VARCHAR(20) DEFAULT 'PASSWORD',
			deleted BOOLEAN DEFAULT FALSE
		);
		CREATE TABLE IF NOT EXISTS certificates (
			id VARCHAR(36) PRIMARY KEY,
			name VARCHAR(255) NOT NULL,
			domain VARCHAR(255) NOT NULL,
			issuer VARCHAR(255) DEFAULT '',
			serial_number VARCHAR(255) DEFAULT '',
			issued_at TIMESTAMP,
			expires_at TIMESTAMP NOT NULL,
			team_id VARCHAR(36) REFERENCES teams(id),
			created_by VARCHAR(255) DEFAULT '',
			created_at TIMESTAMP DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS audit_logs (
			id BIGSERIAL PRIMARY KEY,
			action VARCHAR(50) NOT NULL,
			entity_type VARCHAR(50) NOT NULL,
			entity_id VARCHAR(36) DEFAULT '',
			user_id VARCHAR(36) DEFAULT '',
			username VARCHAR(255) DEFAULT '',
			team_id VARCHAR(36) DEFAULT '',
			details TEXT DEFAULT '',
			timestamp TIMESTAMP DEFAULT NOW(),
			ip_address VARCHAR(45) DEFAULT ''
		);
	`)
	return err
}

func logAudit(action, entityType, entityID, userID, username, teamID, details, ip string) {
	_, err := db.Exec(context.Background(),
		`INSERT INTO audit_logs (action, entity_type, entity_id, user_id, username, team_id, details, ip_address)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		action, entityType, entityID, userID, username, teamID, details, ip)
	if err != nil {
		log.Printf("Warning: audit log write failed: %v", err)
	}
}

func getUserByUsername(username string) (*User, error) {
	u := &User{}
	err := db.QueryRow(context.Background(),
		`SELECT id, username, password_hash, role, blackcode_hash, created_at FROM users WHERE username=$1`, username).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.BlackcodeHash, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	rows, _ := db.Query(context.Background(), `SELECT t.id, t.name, t.description, t.is_private, t.created FROM teams t JOIN user_teams ut ON t.id=ut.team_id WHERE ut.user_id=$1`, u.ID)
	defer rows.Close()
	for rows.Next() {
		var t Team
		rows.Scan(&t.ID, &t.Name, &t.Description, &t.IsPrivate, &t.Created)
		u.Teams = append(u.Teams, t)
	}
	return u, nil
}

func getUserByID(id string) (*User, error) {
	u := &User{}
	err := db.QueryRow(context.Background(),
		`SELECT id, username, password_hash, role, blackcode_hash, created_at FROM users WHERE id=$1`, id).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.BlackcodeHash, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	return u, nil
}

func getAllTeams() ([]Team, error) {
	rows, err := db.Query(context.Background(), `SELECT id, name, description, is_private, created FROM teams ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var teams []Team
	for rows.Next() {
		var t Team
		rows.Scan(&t.ID, &t.Name, &t.Description, &t.IsPrivate, &t.Created)
		teams = append(teams, t)
	}
	return teams, nil
}

func getTeamByID(id string) (*Team, error) {
	t := &Team{}
	err := db.QueryRow(context.Background(), `SELECT id, name, description, is_private, created FROM teams WHERE id=$1`, id).
		Scan(&t.ID, &t.Name, &t.Description, &t.IsPrivate, &t.Created)
	if err != nil {
		return nil, err
	}
	return t, nil
}

func getTeamMemberCount(teamID string) int {
	var count int
	db.QueryRow(context.Background(), `SELECT COUNT(*) FROM user_teams WHERE team_id=$1`, teamID).Scan(&count)
	return count
}

func getAllUsers() ([]User, error) {
	rows, err := db.Query(context.Background(), `SELECT id, username, role, created_at FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []User
	for rows.Next() {
		var u User
		rows.Scan(&u.ID, &u.Username, &u.Role, &u.CreatedAt)
		teams, _ := getUserTeams(u.ID)
		u.Teams = teams
		users = append(users, u)
	}
	return users, nil
}

func getUserTeams(userID string) ([]Team, error) {
	rows, err := db.Query(context.Background(), `SELECT t.id, t.name, t.description, t.is_private, t.created FROM teams t JOIN user_teams ut ON t.id=ut.team_id WHERE ut.user_id=$1`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var teams []Team
	for rows.Next() {
		var t Team
		rows.Scan(&t.ID, &t.Name, &t.Description, &t.IsPrivate, &t.Created)
		teams = append(teams, t)
	}
	return teams, nil
}

func getAllEntries(user *User, blackcodeVerified bool) ([]Entry, error) {
	privateID, _ := getPrivateTeamID()
	
	if blackcodeVerified {
		// Blackcode active: show ALL entries including private
		rows, err := db.Query(context.Background(), `SELECT e.id, e.title, e.username, e.url, e.notes, e.category, e.team_id, t.name, e.created_by, e.created_at, e.updated_at, e.type, e.deleted FROM entries e LEFT JOIN teams t ON e.team_id=t.id WHERE e.deleted=false ORDER BY e.created_at DESC`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanEntries(rows)
	}
	
	if user.Role == "ADMIN" {
		// Admin without blackcode: team entries + own private only
		rows, err := db.Query(context.Background(), `SELECT e.id, e.title, e.username, e.url, e.notes, e.category, e.team_id, t.name, e.created_by, e.created_at, e.updated_at, e.type, e.deleted FROM entries e LEFT JOIN teams t ON e.team_id=t.id WHERE e.deleted=false AND (e.team_id != $1 OR e.created_by = $2) ORDER BY e.created_at DESC`, privateID, user.Username)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanEntries(rows)
	}
	
	// Regular user: own private + team entries from member teams
	teamIDs := make([]string, 0)
	for _, t := range user.Teams {
		teamIDs = append(teamIDs, t.ID)
	}
	if len(teamIDs) == 0 {
		return []Entry{}, nil
	}
	rows, err := db.Query(context.Background(), `SELECT e.id, e.title, e.username, e.url, e.notes, e.category, e.team_id, t.name, e.created_by, e.created_at, e.updated_at, e.type, e.deleted FROM entries e LEFT JOIN teams t ON e.team_id=t.id WHERE e.deleted=false AND ((e.team_id = $1 AND e.created_by = $2) OR (e.team_id = ANY($3) AND e.team_id != $1)) ORDER BY e.created_at DESC`, privateID, user.Username, teamIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEntries(rows)
}

func searchEntries(user *User, query string, blackcodeVerified bool) ([]Entry, error) {
	q := "%" + query + "%"
	privateID, _ := getPrivateTeamID()
	
	if blackcodeVerified {
		rows, err := db.Query(context.Background(), `SELECT e.id, e.title, e.username, e.url, e.notes, e.category, e.team_id, t.name, e.created_by, e.created_at, e.updated_at, e.type, e.deleted FROM entries e LEFT JOIN teams t ON e.team_id=t.id WHERE e.deleted=false AND (LOWER(e.title) LIKE LOWER($1) OR LOWER(e.username) LIKE LOWER($1) OR LOWER(e.url) LIKE LOWER($1)) ORDER BY e.created_at DESC`, q)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanEntries(rows)
	}
	
	if user.Role == "ADMIN" {
		rows, err := db.Query(context.Background(), `SELECT e.id, e.title, e.username, e.url, e.notes, e.category, e.team_id, t.name, e.created_by, e.created_at, e.updated_at, e.type, e.deleted FROM entries e LEFT JOIN teams t ON e.team_id=t.id WHERE e.deleted=false AND (e.team_id != $1 OR e.created_by = $2) AND (LOWER(e.title) LIKE LOWER($3) OR LOWER(e.username) LIKE LOWER($3) OR LOWER(e.url) LIKE LOWER($3)) ORDER BY e.created_at DESC`, privateID, user.Username, q)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanEntries(rows)
	}
	
	teamIDs := make([]string, 0)
	for _, t := range user.Teams {
		teamIDs = append(teamIDs, t.ID)
	}
	if len(teamIDs) == 0 {
		return []Entry{}, nil
	}
	rows, err := db.Query(context.Background(), `SELECT e.id, e.title, e.username, e.url, e.notes, e.category, e.team_id, t.name, e.created_by, e.created_at, e.updated_at, e.type, e.deleted FROM entries e LEFT JOIN teams t ON e.team_id=t.id WHERE e.deleted=false AND ((e.team_id = $1 AND e.created_by = $2) OR (e.team_id = ANY($3) AND e.team_id != $1)) AND (LOWER(e.title) LIKE LOWER($4) OR LOWER(e.username) LIKE LOWER($4) OR LOWER(e.url) LIKE LOWER($4)) ORDER BY e.created_at DESC`, privateID, user.Username, teamIDs, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEntries(rows)
}

func scanEntries(rows pgx.Rows) ([]Entry, error) {
	var entries []Entry
	for rows.Next() {
		var e Entry
		rows.Scan(&e.ID, &e.Title, &e.Username, &e.URL, &e.Notes, &e.Category, &e.TeamID, &e.TeamName, &e.CreatedBy, &e.CreatedAt, &e.UpdatedAt, &e.Type, &e.Deleted)
		entries = append(entries, e)
	}
	return entries, nil
}

func getEntryByID(id string) (*Entry, error) {
	e := &Entry{}
	err := db.QueryRow(context.Background(), `SELECT e.id, e.title, e.username, e.encrypted_password, e.url, e.notes, e.category, e.team_id, t.name, e.created_by, e.created_at, e.updated_at, e.type, e.deleted FROM entries e LEFT JOIN teams t ON e.team_id=t.id WHERE e.id=$1`, id).
		Scan(&e.ID, &e.Title, &e.Username, &e.EncryptedPassword, &e.URL, &e.Notes, &e.Category, &e.TeamID, &e.TeamName, &e.CreatedBy, &e.CreatedAt, &e.UpdatedAt, &e.Type, &e.Deleted)
	if err != nil {
		return nil, err
	}
	return e, nil
}

func insertEntry(e *Entry) error {
	_, err := db.Exec(context.Background(),
		`INSERT INTO entries (id, title, username, encrypted_password, url, notes, category, team_id, created_by, created_at, updated_at, type, deleted)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		e.ID, e.Title, e.Username, e.EncryptedPassword, e.URL, e.Notes, e.Category, e.TeamID, e.CreatedBy, e.CreatedAt, e.UpdatedAt, e.Type, e.Deleted)
	return err
}

func updateEntry(e *Entry) error {
	_, err := db.Exec(context.Background(),
		`UPDATE entries SET title=$1, username=$2, url=$3, notes=$4, category=$5, updated_at=$6 WHERE id=$7`,
		e.Title, e.Username, e.URL, e.Notes, e.Category, e.UpdatedAt, e.ID)
	return err
}

func updateEntryPassword(id, encPassword string) error {
	_, err := db.Exec(context.Background(), `UPDATE entries SET encrypted_password=$1 WHERE id=$2`, encPassword, id)
	return err
}

func softDeleteEntry(id string) error {
	_, err := db.Exec(context.Background(), `UPDATE entries SET deleted=true, updated_at=$1 WHERE id=$2`, time.Now(), id)
	return err
}

func createTeam(t *Team) error {
	_, err := db.Exec(context.Background(),
		`INSERT INTO teams (id, name, description, created) VALUES ($1,$2,$3,$4)`,
		t.ID, t.Name, t.Description, t.Created)
	return err
}

func updateTeam(t *Team) error {
	_, err := db.Exec(context.Background(),
		`UPDATE teams SET name=$1, description=$2 WHERE id=$3`,
		t.Name, t.Description, t.ID)
	return err
}

func deleteTeamCascade(id string) error {
	tx, err := db.Begin(context.Background())
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(context.Background(), `UPDATE entries SET deleted=true WHERE team_id=$1`, id); err != nil {
		return fmt.Errorf("failed to soft-delete entries for team: %w", err)
	}
	if _, err := tx.Exec(context.Background(), `DELETE FROM user_teams WHERE team_id=$1`, id); err != nil {
		return fmt.Errorf("failed to delete team memberships: %w", err)
	}
	if _, err := tx.Exec(context.Background(), `DELETE FROM teams WHERE id=$1`, id); err != nil {
		return fmt.Errorf("failed to delete team: %w", err)
	}
	return tx.Commit(context.Background())
}

func createUserTeams(userID string, teamIDs []string) error {
	if _, err := db.Exec(context.Background(), `DELETE FROM user_teams WHERE user_id=$1`, userID); err != nil {
		return fmt.Errorf("failed to clear user teams: %w", err)
	}
	for _, tid := range teamIDs {
		if _, err := db.Exec(context.Background(), `INSERT INTO user_teams (user_id, team_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, userID, tid); err != nil {
			return fmt.Errorf("failed to assign team: %w", err)
		}
	}
	return nil
}

func insertUser(u *User) error {
	_, err := db.Exec(context.Background(),
		`INSERT INTO users (id, username, password_hash, role, blackcode_hash, created_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		u.ID, u.Username, u.PasswordHash, u.Role, u.BlackcodeHash, u.CreatedAt)
	return err
}

func updateUser(u *User) error {
	_, err := db.Exec(context.Background(),
		`UPDATE users SET username=$1, password_hash=$2, role=$3 WHERE id=$4`,
		u.Username, u.PasswordHash, u.Role, u.ID)
	return err
}

func deleteUser(id string) error {
	if _, err := db.Exec(context.Background(), `DELETE FROM user_teams WHERE user_id=$1`, id); err != nil {
		return fmt.Errorf("failed to delete user teams: %w", err)
	}
	_, err := db.Exec(context.Background(), `DELETE FROM users WHERE id=$1`, id)
	return err
}

func usernameExists(username string) bool {
	var count int
	db.QueryRow(context.Background(), `SELECT COUNT(*) FROM users WHERE username=$1`, username).Scan(&count)
	return count > 0
}

// Private team helpers
func getPrivateTeamID() (string, error) {
	var id string
	err := db.QueryRow(context.Background(), `SELECT id FROM teams WHERE is_private=true LIMIT 1`).Scan(&id)
	return id, err
}

func isPrivateTeamID(teamID string) bool {
	var isPrivate bool
	db.QueryRow(context.Background(), `SELECT is_private FROM teams WHERE id=$1`, teamID).Scan(&isPrivate)
	return isPrivate
}

func ensureUserHasPrivateTeam(userID, username string) {
	privateID, err := getPrivateTeamID()
	if err != nil {
		return
	}
	db.Exec(context.Background(), `INSERT INTO user_teams (user_id, team_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, userID, privateID)
}

// Blackcode helpers
func getBlackcodeHash() string {
	var hash string
	db.QueryRow(context.Background(), `SELECT blackcode_hash FROM users WHERE role='ADMIN' AND blackcode_hash!='' LIMIT 1`).Scan(&hash)
	return hash
}

func verifyBlackcode(input string) bool {
	hash := getBlackcodeHash()
	if hash == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(input)) == nil
}

func getAllCertificates(user *User) ([]Certificate, error) {
	if user.Role == "ADMIN" {
		rows, err := db.Query(context.Background(), `SELECT c.id, c.name, c.domain, c.issuer, c.serial_number, c.issued_at, c.expires_at, c.team_id, t.name, c.created_by, c.created_at FROM certificates c LEFT JOIN teams t ON c.team_id=t.id ORDER BY c.expires_at`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanCerts(rows)
	}
	teamIDs := make([]string, len(user.Teams))
	for i, t := range user.Teams {
		teamIDs[i] = t.ID
	}
	if len(teamIDs) == 0 {
		return []Certificate{}, nil
	}
	rows, err := db.Query(context.Background(), `SELECT c.id, c.name, c.domain, c.issuer, c.serial_number, c.issued_at, c.expires_at, c.team_id, t.name, c.created_by, c.created_at FROM certificates c LEFT JOIN teams t ON c.team_id=t.id WHERE c.team_id=ANY($1) ORDER BY c.expires_at`, teamIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCerts(rows)
}

func scanCerts(rows pgx.Rows) ([]Certificate, error) {
	var certs []Certificate
	for rows.Next() {
		var c Certificate
		rows.Scan(&c.ID, &c.Name, &c.Domain, &c.Issuer, &c.SerialNumber, &c.IssuedAt, &c.ExpiresAt, &c.TeamID, &c.TeamName, &c.CreatedBy, &c.CreatedAt)
		certs = append(certs, c)
	}
	return certs, nil
}

func getExpiringSoonCertificates(days int) ([]Certificate, error) {
	threshold := time.Now().AddDate(0, 0, days)
	rows, err := db.Query(context.Background(), `SELECT c.id, c.name, c.domain, c.issuer, c.serial_number, c.issued_at, c.expires_at, c.team_id, t.name, c.created_by, c.created_at FROM certificates c LEFT JOIN teams t ON c.team_id=t.id WHERE c.expires_at >= NOW() AND c.expires_at <= $1 ORDER BY c.expires_at`, threshold)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCerts(rows)
}

func insertCertificate(c *Certificate) error {
	_, err := db.Exec(context.Background(),
		`INSERT INTO certificates (id, name, domain, issuer, serial_number, issued_at, expires_at, team_id, created_by, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		c.ID, c.Name, c.Domain, c.Issuer, c.SerialNumber, c.IssuedAt, c.ExpiresAt, c.TeamID, c.CreatedBy, c.CreatedAt)
	return err
}

func updateCertificate(c *Certificate) error {
	_, err := db.Exec(context.Background(),
		`UPDATE certificates SET name=$1, domain=$2, issuer=$3, serial_number=$4, issued_at=$5, expires_at=$6, team_id=$7 WHERE id=$8`,
		c.Name, c.Domain, c.Issuer, c.SerialNumber, c.IssuedAt, c.ExpiresAt, c.TeamID, c.ID)
	return err
}

func deleteCertificate(id string) error {
	_, err := db.Exec(context.Background(), `DELETE FROM certificates WHERE id=$1`, id)
	return err
}

func getAuditLogs(page, size int) ([]AuditLog, int, error) {
	var total int
	db.QueryRow(context.Background(), `SELECT COUNT(*) FROM audit_logs`).Scan(&total)
	offset := page * size
	rows, err := db.Query(context.Background(), `SELECT id, action, entity_type, entity_id, user_id, username, team_id, details, timestamp, ip_address FROM audit_logs ORDER BY timestamp DESC LIMIT $1 OFFSET $2`, size, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var logs []AuditLog
	for rows.Next() {
		var l AuditLog
		rows.Scan(&l.ID, &l.Action, &l.EntityType, &l.EntityID, &l.UserID, &l.Username, &l.TeamID, &l.Details, &l.Timestamp, &l.IPAddress)
		logs = append(logs, l)
	}
	return logs, total, nil
}

func exportAllData() (map[string]any, error) {
	users, _ := getAllUsers()
	teams, _ := getAllTeams()
	rows, err := db.Query(context.Background(), `SELECT id, title, username, encrypted_password, url, notes, category, team_id, '' as team_name, created_by, created_at, updated_at, type, deleted FROM entries`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entries, _ := scanEntries(rows)
	return map[string]any{"users": users, "teams": teams, "entries": entries}, nil
}
