package model

import (
	"errors"
	"fmt"
	"strings"
)

// ValidateDomainName checks that name is a valid DNS hostname suitable for a mail domain
// and free of path traversal, whitespace, or control characters.
func ValidateDomainName(name string) error {
	if name == "" {
		return errors.New("domain name must not be empty")
	}
	if len(name) > 253 {
		return errors.New("domain name exceeds 253 characters")
	}
	if strings.Contains(name, "..") || strings.ContainsAny(name, "/\\@ \t\r\n") {
		return errors.New("domain name contains invalid characters")
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return errors.New("domain name must contain at least two labels")
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return errors.New("invalid domain label length")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("domain label must not start or end with '-'")
		}
		for i := range len(label) {
			c := label[i]
			isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if !isAlphaNum && c != '-' {
				return fmt.Errorf("domain label contains invalid character %q", c)
			}
		}
	}
	return nil
}

// ValidateLocalPart checks that localPart is a safe email local-part without path separators,
// traversal sequences, whitespace, or control characters.
func ValidateLocalPart(localPart string) error {
	if localPart == "" {
		return errors.New("local part must not be empty")
	}
	if len(localPart) > 64 {
		return errors.New("local part exceeds 64 characters")
	}
	if localPart == "." || localPart == ".." || strings.HasPrefix(localPart, ".") || strings.HasSuffix(localPart, ".") || strings.Contains(localPart, "..") {
		return errors.New("local part contains invalid dot sequence")
	}
	for i := range len(localPart) {
		c := localPart[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if isAlphaNum {
			continue
		}
		switch c {
		case '.', '_', '-', '+', '%', '=':
			continue
		default:
			return fmt.Errorf("local part contains invalid character %q", c)
		}
	}
	return nil
}
