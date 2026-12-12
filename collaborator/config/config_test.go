package config

import "testing"

func TestLoadRejectsExampleSecrets(t *testing.T) {
	t.Setenv("COLLAB_SECRET", "change-me")
	if _, err := Load(); err == nil {
		t.Fatal("Load accepted the example COLLAB_SECRET")
	}
}

func TestLoadAcceptsGeneratedSecret(t *testing.T) {
	t.Setenv("COLLAB_SECRET", "0123456789abcdef0123456789abcdef")
	if _, err := Load(); err != nil {
		t.Fatalf("Load rejected a generated secret: %v", err)
	}
}
