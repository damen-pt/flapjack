package bmc

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// DefaultCredentialsDir holds per-BMC credentials, one file per
// credentialRef.
const DefaultCredentialsDir = "/etc/flapjack/bmc"

var credName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Credential reads the credential a node's bmc.credentialRef names: a
// file in dir holding the password, or a user name and the password on
// two lines. A site that gives every BMC its own password keeps one
// compromised BMC from yielding the rest.
func Credential(dir, ref, defUser string) (user, password string, err error) {
	if !credName.MatchString(ref) {
		return "", "", fmt.Errorf("credentialRef %q: want a plain file name", ref)
	}
	if dir == "" {
		dir = DefaultCredentialsDir
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", "", err
	}
	defer root.Close()
	b, err := root.ReadFile(ref)
	if err != nil {
		return "", "", err
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	switch len(lines) {
	case 1:
		user, password = defUser, strings.TrimSpace(lines[0])
	case 2:
		user, password = strings.TrimSpace(lines[0]), strings.TrimSpace(lines[1])
	default:
		return "", "", errors.New("credential file: want the password, or a user and the password on two lines")
	}
	if password == "" {
		return "", "", fmt.Errorf("credential %s has no password", ref)
	}
	return user, password, nil
}
