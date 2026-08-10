/*
 * Copyright (c) 2026 SecareLupus
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

package config

import (
	"os"
)

// Version is injected at build time
var Version = "dev"

// Config holds all configuration for the SSH CA
type Config struct {
	BindAddr string
	DBPath   string
	KeyPath  string
	Mode     string // "online" or "offline"
	// Security configuration
	PKCS11               PKCS11Config   `json:"pkcs11"`
	HardenedTrustSync    bool           `json:"hardened_trust_sync"`
	OIDC                 OIDCConfig     `json:"oidc"`
	WebAuthn             WebAuthnConfig `json:"webauthn"`
	AuditWebhookURL      string         `json:"audit_webhook_url"`
	CAPassphrase         string         `json:"ca_passphrase"`
	DBEncryptionKey      string         `json:"db_encryption_key"`
	SessionSecret        string         `json:"session_secret"`
	InitialAdminPassword string         `json:"initial_admin_password"`
	Production           bool           `json:"production"`
	// Root CA bootstrap (intermediate only)
	RootCAURL    string `json:"root_ca_url"`
	RootCAAPIKey string `json:"root_ca_api_key"`
}

type OIDCConfig struct {
	Enabled      bool   `json:"enabled"`
	IssuerURL    string `json:"issuer_url"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RedirectURL  string `json:"redirect_url"`
}

type WebAuthnConfig struct {
	RPDisplayName string `json:"rp_display_name"`
	RPID          string `json:"rp_id"`
	RPOrigin      string `json:"rp_origin"`
}

type PKCS11Config struct {
	Enabled      bool   `json:"enabled"`
	Module       string `json:"module"`
	TokenLabel   string `json:"token_label"`
	PIN          string `json:"pin"`
	KeyLabel     string `json:"key_label"`
	UserKeyLabel string `json:"user_key_label"`
	HostKeyLabel string `json:"host_key_label"`
}

// Load reads configuration from environment variables or defaults
func Load() (*Config, error) {
	mode := os.Getenv("CA_MODE")
	if mode == "" {
		mode = "online"
	}

	bindAddr := os.Getenv("BIND_ADDR")
	if bindAddr == "" {
		bindAddr = ":8080"
	}

	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "ssh-ca.db"
	}

	keyPath := os.Getenv("KEY_PATH")
	if keyPath == "" {
		keyPath = "ca-keys"
	}

	hardened := os.Getenv("CA_HARDENED_SYNC") == "true"

	oidcEnabled := os.Getenv("OIDC_ENABLED") == "true"
	oidcIssuer := os.Getenv("OIDC_ISSUER_URL")
	oidcClientID := os.Getenv("OIDC_CLIENT_ID")
	oidcSecret := os.Getenv("OIDC_CLIENT_SECRET")
	oidcRedirect := os.Getenv("OIDC_REDIRECT_URL")
	caPassphrase := os.Getenv("CA_PASSPHRASE")
	dbEncKey := os.Getenv("DB_ENCRYPTION_KEY")
	webhookURL := os.Getenv("AUDIT_WEBHOOK_URL")
	sessionSecret := os.Getenv("SESSION_SECRET")
	initialAdminPassword := os.Getenv("INITIAL_ADMIN_PASSWORD")
	production := os.Getenv("FENRIR_ENV") == "production"
	rootCAURL := os.Getenv("ROOT_CA_URL")
	rootCAAPIKey := os.Getenv("ROOT_CA_API_KEY")

	rpName := os.Getenv("WEBAUTHN_RP_DISPLAY_NAME")
	if rpName == "" {
		rpName = "Homelab SSH CA"
	}
	rpID := os.Getenv("WEBAUTHN_RP_ID")
	if rpID == "" {
		rpID = "localhost"
	}
	rpOrigin := os.Getenv("WEBAUTHN_RP_ORIGIN")
	if rpOrigin == "" {
		rpOrigin = "http://localhost:8080"
	}

	pkcs11Enabled := os.Getenv("PKCS11_ENABLED") == "true"
	pkcs11Module := os.Getenv("PKCS11_MODULE")
	pkcs11TokenLabel := os.Getenv("PKCS11_TOKEN_LABEL")
	pkcs11PIN := os.Getenv("PKCS11_PIN")
	pkcs11KeyLabel := os.Getenv("PKCS11_KEY_LABEL")
	pkcs11UserKeyLabel := os.Getenv("PKCS11_USER_KEY_LABEL")
	pkcs11HostKeyLabel := os.Getenv("PKCS11_HOST_KEY_LABEL")

	return &Config{
		BindAddr:          bindAddr,
		DBPath:            dbPath,
		KeyPath:           keyPath,
		Mode:              mode,
		HardenedTrustSync: hardened,
		PKCS11: PKCS11Config{
			Enabled:      pkcs11Enabled,
			Module:       pkcs11Module,
			TokenLabel:   pkcs11TokenLabel,
			PIN:          pkcs11PIN,
			KeyLabel:     pkcs11KeyLabel,
			UserKeyLabel: pkcs11UserKeyLabel,
			HostKeyLabel: pkcs11HostKeyLabel,
		},
		OIDC: OIDCConfig{
			Enabled:      oidcEnabled,
			IssuerURL:    oidcIssuer,
			ClientID:     oidcClientID,
			ClientSecret: oidcSecret,
			RedirectURL:  oidcRedirect,
		},
		WebAuthn: WebAuthnConfig{
			RPDisplayName: rpName,
			RPID:          rpID,
			RPOrigin:      rpOrigin,
		},
		AuditWebhookURL:      webhookURL,
		CAPassphrase:         caPassphrase,
		DBEncryptionKey:      dbEncKey,
		SessionSecret:        sessionSecret,
		InitialAdminPassword: initialAdminPassword,
		Production:           production,
		RootCAURL:            rootCAURL,
		RootCAAPIKey:         rootCAAPIKey,
	}, nil
}
