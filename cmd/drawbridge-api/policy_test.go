package main

import (
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/policy"
)

func TestGatePolicyDefaults(t *testing.T) {
	t.Setenv("DRAWBRIDGE_MAX_RISK", "")
	t.Setenv("DRAWBRIDGE_MAX_SCAN_AGE", "")
	p, err := gatePolicy()
	if err != nil || p != policy.Default {
		t.Fatalf("policy = %+v, %v; want the default", p, err)
	}
	t.Setenv("DRAWBRIDGE_MAX_RISK", "70")
	t.Setenv("DRAWBRIDGE_MAX_SCAN_AGE", "24h")
	if p, err := gatePolicy(); err != nil || p.MaxRisk != 70 || p.MaxScanAge != 24*time.Hour {
		t.Fatalf("policy = %+v, %v", p, err)
	}
}

// A policy the server cannot read stops it rather than falling back.
func TestGatePolicyRefusesBadValues(t *testing.T) {
	for _, env := range [][2]string{
		{"DRAWBRIDGE_MAX_RISK", "eighty"}, {"DRAWBRIDGE_MAX_RISK", "101"},
		{"DRAWBRIDGE_MAX_SCAN_AGE", "7d"}, {"DRAWBRIDGE_MAX_SCAN_AGE", "0s"}, {"DRAWBRIDGE_MAX_SCAN_AGE", "1000h"},
	} {
		t.Setenv("DRAWBRIDGE_MAX_RISK", "")
		t.Setenv("DRAWBRIDGE_MAX_SCAN_AGE", "")
		t.Setenv(env[0], env[1])
		if _, err := gatePolicy(); err == nil {
			t.Errorf("%s=%s was accepted", env[0], env[1])
		}
	}
}
