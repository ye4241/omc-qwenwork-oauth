package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

const (
	qwenworkCosyVersion     = "1.1.59"
	qwenworkCosyClientType  = "6"
	qwenworkCosyProduct     = "qoder_work"
	qwenworkCosyScene       = "qwork"
	qwenworkModelsPath      = "/algo/api/v2/model/list?Encode=1"
	qwenworkCosyPublicKeyPM = `-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDA8iMH5c02LilrsERw9t6Pv5Nc
4k6Pz1EaDicBMpdpxKduSZu5OANqUq8er4GM95omAGIOPOh+Nx0spthYA2BqGz+l
6HRkPJ7S236FZz73In/KVuLnwI8JJ2CbuJap8kvheCCZpmAWpb/cPx/3Vr/J6I17
XcW+ML9FoCI6AOvOzwIDAQAB
-----END PUBLIC KEY-----`
)

var (
	cosyPubKeyOnce sync.Once
	cosyPubKey     *rsa.PublicKey
	cosyPubKeyErr  error
)

func loadCosyPublicKey() (*rsa.PublicKey, error) {
	cosyPubKeyOnce.Do(func() {
		block, _ := pem.Decode([]byte(qwenworkCosyPublicKeyPM))
		if block == nil {
			cosyPubKeyErr = errors.New("invalid COSY RSA PEM")
			return
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			cosyPubKeyErr = err
			return
		}
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			cosyPubKeyErr = errors.New("COSY public key is not RSA")
			return
		}
		cosyPubKey = rsaPub
	})
	return cosyPubKey, cosyPubKeyErr
}

func pkcs7Pad(in []byte, blockSize int) []byte {
	pad := blockSize - (len(in) % blockSize)
	return append(in, bytes.Repeat([]byte{byte(pad)}, pad)...)
}

func cosyUserBlob(cred ResolvedCredential) (infoB64, wrappedKeyB64 string, err error) {
	pub, err := loadCosyPublicKey()
	if err != nil {
		return "", "", err
	}
	raw, err := json.Marshal(map[string]string{
		"uid":                  cred.UID,
		"aid":                  "",
		"name":                 cred.Label,
		"email":                cred.Email,
		"security_oauth_token": cred.Token,
	})
	if err != nil {
		return "", "", err
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", "", err
	}
	aesKey := []byte(hex.EncodeToString(rnd[:])) // 16 ASCII hex bytes used as both key and IV

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return "", "", err
	}
	padded := pkcs7Pad(raw, aes.BlockSize)
	encrypted := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, aesKey).CryptBlocks(encrypted, padded)

	wrapped, err := rsa.EncryptPKCS1v15(rand.Reader, pub, aesKey)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(encrypted), base64.StdEncoding.EncodeToString(wrapped), nil
}

func cosyMachineOS() string {
	switch runtime.GOOS {
	case "darwin":
		return "MacOS"
	case "windows":
		return "Windows"
	case "linux":
		return "Linux"
	default:
		return runtime.GOOS
	}
}

func buildCosyHeaders(targetURL string, cred ResolvedCredential, body string, ts int64) (http.Header, error) {
	machineID := strings.TrimSpace(cred.MachineID)
	if machineID == "" {
		machineID = newUUID()
	}
	info, wrappedKey, err := cosyUserBlob(cred)
	if err != nil {
		return nil, err
	}
	payloadRaw, err := json.Marshal(map[string]string{
		"version":     "v1",
		"requestId":   newUUID(),
		"info":        info,
		"cosyVersion": qwenworkCosyVersion,
		"ideVersion":  "",
	})
	if err != nil {
		return nil, err
	}
	payloadB64 := base64.StdEncoding.EncodeToString(payloadRaw)

	parsed, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}
	signPath := parsed.Path
	if strings.HasPrefix(signPath, "/algo") {
		signPath = strings.TrimPrefix(signPath, "/algo")
	}
	tsStr := strconv.FormatInt(ts, 10)
	sigSum := md5.Sum([]byte(payloadB64 + "\n" + wrappedKey + "\n" + tsStr + "\n" + body + "\n" + signPath))
	sig := hex.EncodeToString(sigSum[:])

	h := http.Header{}
	h.Set("Accept", "application/json")
	h.Set("Accept-Encoding", "identity")
	h.Set("Content-Type", "application/json")
	h.Set("Authorization", "Bearer COSY."+payloadB64+"."+sig)
	h.Set("Cosy-Business-Product", qwenworkCosyProduct)
	h.Set("Cosy-Business-Type", "agent")
	h.Set("Cosy-ClientIp", machineID)
	h.Set("Cosy-ClientType", qwenworkCosyClientType)
	h.Set("Cosy-Data-Policy", "disagree")
	h.Set("Cosy-Date", tsStr)
	h.Set("Cosy-Key", wrappedKey)
	h.Set("Cosy-MachineId", machineID)
	h.Set("Cosy-MachineToken", machineID)
	h.Set("Cosy-MachineType", "5")
	h.Set("Cosy-MachineOS", cosyMachineOS())
	h.Set("Cosy-Scene", qwenworkCosyScene)
	h.Set("Cosy-User", cred.UID)
	h.Set("Cosy-Version", qwenworkCosyVersion)
	h.Set("Login-Version", "v2")
	return h, nil
}
