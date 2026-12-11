//go:build !windows

package main

import "errors"

type localAuthDoc struct {
	Token        string `json:"token"`
	RefreshToken string `json:"refreshToken"`
	ExpiresAt    string `json:"expiresAt"`
	Endpoints    struct {
		APIOrigin string `json:"apiOrigin"`
	} `json:"endpoints"`
}

func readLocalAuth(_ string) (*localAuthDoc, error) {
	return nil, errors.New("local QwenWork client import is only available on Windows; use OAuth login or import an OAuth JSON file instead")
}
