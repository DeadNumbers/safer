package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/term"
)

var (
	err       error
	inputFile string
	password  string
	mode      string
)

func init() {
	flag.StringVar(&mode, "m", "", "encrypt/decrypt (enc/dec)")
	flag.StringVar(&inputFile, "i", "", "input file/dir")
	flag.StringVar(&password, "p", "", "password")
	flag.Parse()
}

func main() {
	if password == "" {
		password, err = ReadPassword("password: ")
		if err != nil {
			log.Fatal(err)
		}
	}
	sum := sha512.Sum512([]byte(password))
	password = ""
	key := []byte(hex.EncodeToString(sum[:])[:32])
	switch mode {
	case "e", "enc", "encrypt":
		if !isDir(inputFile) {
			err := EncryptFileGCM(inputFile, inputFile+".enc", key)
			if err != nil {
				log.Fatal(err)
			}
			os.Remove(inputFile)
		} else {
			err := procDir(inputFile, key)
			if err != nil {
				log.Fatal(err)
			}
		}
	case "d", "dec", "decrypt":
		if !isDir(inputFile) {
			err = DecryptFileGCM(inputFile, strings.TrimSuffix(inputFile, ".enc"), key)
			if err != nil {
				log.Fatal(err)
			}
			os.Remove(inputFile)
		} else {
			err := procDir(inputFile, key)
			if err != nil {
				log.Fatal(err)
			}
		}
	default:
		log.Fatal("unknown mode")
	}
}

func procDir(root string, key []byte) error {
	files, err := wDir(root)
	if err != nil {
		return err
	}
	switch mode {
	case "e", "enc", "encrypt":
		for _, file := range files {
			err := EncryptFileGCM(file, file+".enc", key)
			if err != nil {
				log.Println(file, err.Error())
			} else {
				os.Remove(file)
			}
		}
	case "d", "dec", "decrypt":
		for _, file := range files {
			err := DecryptFileGCM(file, strings.TrimSuffix(file, ".enc"), key)
			if err != nil {
				log.Println(file, err.Error())
			} else {
				os.Remove(file)
			}
		}
	default:
		log.Fatal("unknown mode")
	}
	return nil
}

func EncryptFileGCM(inputPath, outputPath string, key []byte) error {
	if len(key) != 32 {
		return fmt.Errorf("invalid key length: %d (must be 32 bytes)", len(key))
	}

	fIn, err := os.Open(inputPath)
	if err != nil {
		return err
	}
	defer fIn.Close()

	fOut, err := os.Create(outputPath)
	if err != nil {
		return err
	}
	defer fOut.Close()

	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	if _, err := fOut.Write(nonce); err != nil {
		return err
	}

	plaintext, err := io.ReadAll(fIn)
	if err != nil {
		return err
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)
	_, err = fOut.Write(ciphertext)
	return err
}

func DecryptFileGCM(inputPath, outputPath string, key []byte) error {
	if len(key) != 32 {
		return fmt.Errorf("invalid key length: %d (must be 32 bytes)", len(key))
	}

	fIn, err := os.Open(inputPath)
	if err != nil {
		return err
	}
	defer fIn.Close()

	fOut, err := os.Create(outputPath)
	if err != nil {
		return err
	}
	defer fOut.Close()

	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	nonceSize := gcm.NonceSize()
	nonce := make([]byte, nonceSize)
	if _, err = io.ReadFull(fIn, nonce); err != nil {
		return fmt.Errorf("failed to read nonce: %w", err)
	}

	ciphertext, err := io.ReadAll(fIn)
	if err != nil {
		return err
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return fmt.Errorf("decryption failed (wrong key or corrupted data): %w", err)
	}

	_, err = fOut.Write(plaintext)
	return err
}

func ReadPassword(prompt string) (string, error) {
	fmt.Print(prompt)
	bytePassword, err := term.ReadPassword(int(syscall.Stdin))
	if err != nil {
		return "", err
	}
	fmt.Println()
	return string(bytePassword), nil
}

func wDir(root string) ([]string, error) {
	var files []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			if info.Mode()&os.ModeSymlink != 0 {
				return nil
			}
		}
		if info.IsDir() {
			return nil
		}
		files = append(files, path)
		return nil
	})

	if err != nil {
		return nil, err
	}

	return files, nil
}

func isDir(f string) bool {
	file, err := os.Open(f)
	if err != nil {
		return false
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		return false
	}
	return stat.IsDir()
}
