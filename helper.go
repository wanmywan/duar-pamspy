package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"strings"
)

type Payload struct {
	EncKey string `json:"k"`
	Data   string `json:"d"`
	Nonce  string `json:"n"`
}

func generateKeys() {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fmt.Printf("[!] failed to generate key: %v\n", err)
		return
	}

	privBytes := x509.MarshalPKCS1PrivateKey(privateKey)
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: privBytes})
	os.WriteFile("private.pem", privPEM, 0600)
	fmt.Println("[+] Private Key save in: private.pem (secrets!)")

	pubBytes, _ := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes})
	os.WriteFile("public.pem", pubPEM, 0644)
	fmt.Println("[+] Public Key save in: public.pem (Use in main.go)")
}

func decryptSingle(inputBase64 string, privKey *rsa.PrivateKey) (string, error) {
	rootJSON, err := base64.StdEncoding.DecodeString(strings.TrimSpace(inputBase64))
	if err != nil {
		return "", fmt.Errorf("base64 decode error")
	}

	var p Payload
	if err := json.Unmarshal(rootJSON, &p); err != nil {
		return "", fmt.Errorf("json parse error")
	}

	encKeyBytes, _ := base64.StdEncoding.DecodeString(p.EncKey)
	aesKey, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, privKey, encKeyBytes, nil)
	if err != nil {
		return "", fmt.Errorf("rsa decrypt error (check your private key)")
	}

	dataBytes, _ := base64.StdEncoding.DecodeString(p.Data)
	nonceBytes, _ := base64.StdEncoding.DecodeString(p.Nonce)
	aesBlock, _ := aes.NewCipher(aesKey)
	gcm, _ := cipher.NewGCM(aesBlock)
	plaintext, err := gcm.Open(nil, nonceBytes, dataBytes, nil)
	if err != nil {
		return "", fmt.Errorf("aes decrypt error")
	}

	return string(plaintext), nil
}

func loadPrivateKey(path string) (*rsa.PrivateKey, error) {
	privPEM, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(privPEM)
	if block == nil {
		return nil, fmt.Errorf("private key format error")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

const (
	ColorReset  = "\033[0m"
	ColorRed    = "\033[31m"
	ColorGreen  = "\033[32m"
	ColorYellow = "\033[33m"
	ColorBlue   = "\033[34m"
	ColorCyan   = "\033[36m"
	ColorGray   = "\033[90m"
	ColorBold   = "\033[1m"
)

func processBatch(sourcePath string, privKeyPath string) {
	privKey, err := loadPrivateKey(privKeyPath)
	if err != nil {
		fmt.Printf("%s[!] Error: %v%s\n", ColorRed, err, ColorReset)
		return
	}

	file, err := os.Open(sourcePath)
	if err != nil {
		fmt.Printf("%s[!] Failed to open input file: %v%s\n", ColorRed, err, ColorReset)
		return
	}
	defer file.Close()

	fmt.Printf("%s[*] Processing decryption from: %s%s%s\n", ColorBlue, ColorBold, sourcePath, ColorReset)
	scanner := bufio.NewScanner(file)
	count := 0
	success := 0
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		count++
		result, err := decryptSingle(line, privKey)
		if err != nil {
			fmt.Printf("%s[ Line %d ] Error: %v%s\n", ColorRed, count, err, ColorReset)
			continue
		}
		success++
		printCooledOutput(result, count)
	}

	fmt.Printf("\n%s[*] Done Line: %d, Success: %s%d%s, Failed: %s%d%s\n",
		ColorBlue, count, ColorGreen, success, ColorBlue, ColorRed, count-success, ColorReset)
}

func printCooledOutput(result string, count int) {
	fmt.Printf("\n%s%s[ DECRYPTED RESULT #%d ]%s\n", ColorCyan, ColorBold, count, ColorReset)
	lines := strings.Split(result, "\n")
	for _, line := range lines {
		parts := strings.SplitN(line, ": ", 2)
		if len(parts) == 2 {
			fmt.Printf("%s%s%-10s: %s%s\n", ColorYellow, ColorBold, parts[0], ColorReset, parts[1])
		} else {
			fmt.Printf("%s%s\n", ColorReset, line)
		}
	}
}

func main() {
	gen := flag.Bool("gen", false, "Generate RSA Key Pair")
	file := flag.String("file", "", "Path ke file berisi list hash base64")
	decrypt := flag.String("decrypt", "", "Single hash base64 (Non-interaktif)")
	keyPath := flag.String("key", "private.pem", "Path ke private key")
	flag.Parse()

	if *gen {
		generateKeys()
		return
	}

	if *file != "" {
		processBatch(*file, *keyPath)
		return
	}

	// load key decrypt
	privKey, err := loadPrivateKey(*keyPath)
	if err != nil {
		fmt.Printf("[!] Error: %v\n", err)
		return
	}

	if *decrypt != "" {
		res, err := decryptSingle(*decrypt, privKey)
		if err != nil {
			fmt.Printf("%s[!] Error: %v%s\n", ColorRed, err, ColorReset)
		} else {
			printCooledOutput(res, 1)
		}
		return
	}

	// MODE INTERAKTIF (Default)
	fmt.Printf("%s%s\n## PAM SPY DECRYPTOR %s\n", ColorBlue, ColorBold, ColorReset)
	fmt.Printf("%s[*] Using key: %s%s%s\n", ColorBlue, ColorYellow, *keyPath, ColorReset)
	fmt.Printf("%s[*] Paste your Base64 hash below (or type 'exit' to quit):%s\n", ColorCyan, ColorReset)
	
	scanner := bufio.NewScanner(os.Stdin)
	for {
		fmt.Printf("\n%s%s# %sPaste Hash: ", ColorBlue, ColorBold, ColorReset)
		if !scanner.Scan() {
			break
		}
		input := strings.TrimSpace(scanner.Text())
		if input == "" {
			continue
		}
		if strings.ToLower(input) == "exit" || strings.ToLower(input) == "quit" {
			break
		}

		res, err := decryptSingle(input, privKey)
		if err != nil {
			fmt.Printf("%s[!] Decryption failed: %v%s\n", ColorRed, err, ColorReset)
		} else {
			printCooledOutput(res, 1)
		}
	}
}
