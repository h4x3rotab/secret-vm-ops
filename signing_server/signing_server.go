package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"github.com/btcsuite/btcd/btcec/v2"
)

var keyTypes = map[string]struct{}{
	"ed25519":   {},
	"secp256k1": {},
}

type Server struct {
	signers map[string]crypto.Signer
}

type SignRequest struct {
	Payload string `json:"payload"`
	KeyType string `json:"key_type"`
}

type SignResponse struct {
	Signature string `json:"signature"`
}

type ecPrivateKey struct {
	Version    int
	PrivateKey []byte
	Parameters asn1.ObjectIdentifier `asn1:"optional,tag:0"`
	PublicKey  asn1.BitString        `asn1:"optional,tag:1"`
}

func NewServer(keysPath string) (*Server, error) {
	signers := make(map[string]crypto.Signer)

	for keyType := range keyTypes {
		log.Printf("Loading private key for '%s'...", keyType)
		keyFile := filepath.Join(keysPath, fmt.Sprintf("docker_private_key_%s.pem", keyType))

		pemData, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("could not read key %s: %w", keyFile, err)
		}

		block, _ := pem.Decode(pemData)
		if block == nil {
			return nil, fmt.Errorf("failed to decode PEM block for key %s", keyFile)
		}

		var privateKey crypto.PrivateKey

		if keyType == "secp256k1" {
			var key ecPrivateKey
			if _, err := asn1.Unmarshal(block.Bytes, &key); err != nil {
				return nil, fmt.Errorf("failed to parse ASN.1/DER for key %s: %w", keyFile, err)
			}
			priv, _ := btcec.PrivKeyFromBytes(key.PrivateKey)
			privateKey = priv.ToECDSA()
		} else { // ed25519
			pk, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse ed25519 key %s: %w", keyFile, err)
			}
			privateKey = pk
		}

		signer, ok := privateKey.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("key for %s is not a crypto.Signer", keyType)
		}
		signers[keyType] = signer
	}

	return &Server{signers: signers}, nil
}

func (s *Server) signHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, "Only POST method is allowed", http.StatusMethodNotAllowed)
		return
	}

	var req SignRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	signer, ok := s.signers[req.KeyType]
	if !ok {
		writeJSONError(w, "Invalid 'key_type': must be 'ed25519' or 'secp256k1'", http.StatusBadRequest)
		return
	}

	payloadBytes := []byte(req.Payload)
	var signature []byte
	var err error

	switch pub := signer.Public().(type) {
	case ed25519.PublicKey:
		signature, err = signer.Sign(rand.Reader, payloadBytes, crypto.Hash(0))
	case *ecdsa.PublicKey:
		hashed := sha256.Sum256(payloadBytes)
		signature, err = signer.Sign(rand.Reader, hashed[:], crypto.SHA256)
	default:
		log.Printf("Unsupported public key type: %T", pub)
		writeJSONError(w, "Unsupported key type for signing", http.StatusInternalServerError)
		return
	}

	if err != nil {
		log.Printf("ERROR: Failed to sign payload: %v", err)
		writeJSONError(w, "Failed to sign payload", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(SignResponse{
		Signature: base64.StdEncoding.EncodeToString(signature),
	})
}

func writeJSONError(w http.ResponseWriter, message string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": message})
}

func main() {
	keysPath := flag.String("path", "/mnt/secure/keys", "Path to the directory containing private keys.")
	port := flag.String("port", "8000", "Port for the server to listen on.")

	flag.Parse()

	addr := fmt.Sprintf("172.17.0.1:%s", *port)

	server, err := NewServer(*keysPath)
	if err != nil {
		log.Fatalf("🔥 Failed to initialize server: %v", err)
	}

	http.HandleFunc("/sign", server.signHandler)
	log.Printf("🚀 Starting Go signing server on http://%s", addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		log.Fatalf("🔥 Server failed to start: %v", err)
	}
}
