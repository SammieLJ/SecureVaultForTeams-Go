package main

import "time"

type User struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	BlackcodeHash string   `json:"-"`
	Role         string    `json:"role"`
	CreatedAt    time.Time `json:"created_at"`
	Teams        []Team    `json:"teams,omitempty"`
}

type Team struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	IsPrivate   bool      `json:"is_private"`
	Created     time.Time `json:"created"`
}

type Entry struct {
	ID               string    `json:"id"`
	Title            string    `json:"title"`
	Username         string    `json:"username"`
	Password         string    `json:"-"`
	EncryptedPassword string  `json:"-"`
	URL              string    `json:"url"`
	Notes            string    `json:"notes"`
	Category         string    `json:"category"`
	TeamID           string    `json:"team_id"`
	TeamName         string    `json:"team_name"`
	CreatedBy        string    `json:"created_by"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
	Type             string    `json:"type"`
	Deleted          bool      `json:"deleted"`
}

type Certificate struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Domain       string    `json:"domain"`
	Issuer       string    `json:"issuer"`
	SerialNumber string    `json:"serial_number"`
	IssuedAt     time.Time `json:"issued_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	TeamID       string    `json:"team_id"`
	TeamName     string    `json:"team_name"`
	CreatedBy    string    `json:"created_by"`
	CreatedAt    time.Time `json:"created_at"`
}

type AuditLog struct {
	ID         int64     `json:"id"`
	Action     string    `json:"action"`
	EntityType string    `json:"entity_type"`
	EntityID   string    `json:"entity_id"`
	UserID     string    `json:"user_id"`
	Username   string    `json:"username"`
	TeamID     string    `json:"team_id"`
	Details    string    `json:"details"`
	Timestamp  time.Time `json:"timestamp"`
	IPAddress  string    `json:"ip_address"`
}

type Session struct {
	UserID            string
	Username          string
	Role              string
	TeamIDs           []string
	BlackcodeVerified bool
	CSRFToken         string
}

var Categories = []string{
	"General", "Work", "Social", "Finance", "Email",
	"Server", "Database", "API", "Other",
}
