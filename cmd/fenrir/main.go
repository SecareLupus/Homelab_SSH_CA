/*
 * Copyright (c) 2026 SecareLupus
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

package main

import (
	"bytes"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"github.com/SecareLupus/Fenrir_Homelab_SSH_CA/internal/ca"
	"github.com/SecareLupus/Fenrir_Homelab_SSH_CA/internal/config"
	"github.com/SecareLupus/Fenrir_Homelab_SSH_CA/internal/db"
	"github.com/SecareLupus/Fenrir_Homelab_SSH_CA/internal/web"

	"golang.org/x/crypto/ssh"
)

func main() {
	showVersion := flag.Bool("version", false, "Show version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("SSH CA Server %s\n", config.Version)
		return
	}

	// 1. Load Configuration
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	// 2. Initialize Database (SQLite)
	database, err := db.Init(cfg.DBPath, cfg.AuditWebhookURL, cfg.DBEncryptionKey)
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}
	defer database.Close()

	// 3. Initialize CA Service
	caService, err := ca.New(cfg)
	if err != nil {
		log.Fatalf("Failed to initialize CA: %v", err)
	}

	// 4. Auto-bootstrap intermediate trust from root CA (if configured)
	if cfg.Mode == "online" && cfg.RootCAURL != "" {
		bootstrapIntermediate(cfg, caService)
	}

	// 5. Initialize Web Server
	server := web.NewServer(cfg, database, caService)

	// 6. Start Server
	log.Printf("Starting SSH CA on %s", cfg.BindAddr)
	if err := server.Start(); err != nil {
		log.Printf("Server error: %v", err)
		os.Exit(1)
	}
}

// bootstrapIntermediate contacts the root CA to sign this intermediate's
// CA keys, saving the resulting certificates for the trust chain.
// Skips if certificates already exist.
func bootstrapIntermediate(cfg *config.Config, caService *ca.Service) {
	userCertPath := filepath.Join(cfg.KeyPath, "user_ca-cert.pub")
	hostCertPath := filepath.Join(cfg.KeyPath, "host_ca-cert.pub")

	// Check if already bootstrapped
	if fileExists(userCertPath) && fileExists(hostCertPath) {
		log.Printf("Intermediate certificates already exist, skipping bootstrap")
		return
	}

	log.Printf("Root CA URL configured (%s), bootstrapping intermediate trust...", cfg.RootCAURL)

	// Get intermediate public keys
	userPub := caService.GetUserCAPublicKey()
	hostPub := caService.GetHostCAPublicKey()
	if userPub == nil || hostPub == nil {
		log.Printf("Warning: CA keys not available, skipping bootstrap")
		return
	}

	userPubStr := string(ssh.MarshalAuthorizedKey(userPub))
	hostPubStr := string(ssh.MarshalAuthorizedKey(hostPub))

	// Sign user CA
	if !fileExists(userCertPath) {
		if err := signAndSave(cfg.RootCAURL, cfg.RootCAAPIKey, userPubStr, "user", userCertPath); err != nil {
			log.Printf("Failed to sign user CA intermediate: %v", err)
		}
	}

	// Sign host CA
	if !fileExists(hostCertPath) {
		if err := signAndSave(cfg.RootCAURL, cfg.RootCAAPIKey, hostPubStr, "host", hostCertPath); err != nil {
			log.Printf("Failed to sign host CA intermediate: %v", err)
		}
	}

	log.Printf("Intermediate bootstrap complete")
}

func signAndSave(rootURL, apiKey, pubkey, certType, destPath string) error {
	body := fmt.Sprintf(`{"pubkey":%q,"type":%q}`, pubkey, certType)

	req, err := http.NewRequest("POST", rootURL+"/api/v1/ca/sign-intermediate", bytes.NewBufferString(body))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		var buf bytes.Buffer
		buf.ReadFrom(resp.Body)
		return fmt.Errorf("root CA returned %d: %s", resp.StatusCode, buf.String())
	}

	if err := os.WriteFile(destPath, []byte{}, 0600); err != nil {
		// Create the file first so we can write to it
	}
	var buf bytes.Buffer
	buf.ReadFrom(resp.Body)
	if err := os.WriteFile(destPath, buf.Bytes(), 0600); err != nil {
		return fmt.Errorf("write cert: %w", err)
	}

	log.Printf("Saved %s intermediate certificate to %s", certType, destPath)
	return nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
