package tenantdbkeys

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
)

// File names of one database's material in the tenant's directory.
const (
	VerifierFile = "scram_verifier"
	PinFile      = "server.pin"
	PasswordFile = "password"
)

// WriteAll writes everything a database needs into dir, each file once and never overwritten: the root
// certificate, the server certificate and key, the SCRAM verifier, the pin, the tenant's password and the
// group id. The keys are on disk before anything is submitted, so a key is never lost to a failed submit.
func WriteAll(dir string, m Material, groupID [32]byte) error {
	if err := WriteFiles(dir, m); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(dir, VerifierFile), []byte(m.Verifier), 0o600); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(dir, PinFile), m.ServerKeyPin, 0o644); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(dir, PasswordFile), []byte(m.Password), 0o600); err != nil {
		return err
	}
	if err := WriteGroupID(dir, groupID); err != nil {
		return err
	}
	return syncDir(dir)
}

// Files is the material of one database, read back from its directory for a submit.
type Files struct {
	ServerCertPEM []byte
	ServerKeyPEM  []byte
	Verifier      []byte
	Pin           []byte
	GroupID       [32]byte
}

// ReadFiles reads the submit's material from dir and checks that the server certificate matches the pin:
// a directory whose files disagree is refused before anything is sent.
func ReadFiles(dir string) (Files, error) {
	var f Files
	read := func(name string) ([]byte, error) {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("tenantdbkeys: %s: %w", name, err)
		}
		return data, nil
	}
	var err error
	if f.ServerCertPEM, err = read("server.crt"); err != nil {
		return f, err
	}
	if f.ServerKeyPEM, err = read("server.key"); err != nil {
		return f, err
	}
	if f.Verifier, err = read(VerifierFile); err != nil {
		return f, err
	}
	if f.Pin, err = read(PinFile); err != nil {
		return f, err
	}
	if err := VerifyPin(f.ServerCertPEM, f.Pin); err != nil {
		return f, err
	}
	gid, err := read("group_id")
	if err != nil {
		return f, err
	}
	if f.GroupID, err = CheckGroupID(gid); err != nil {
		return f, err
	}
	if bytes.Contains(f.Verifier, []byte("\n")) {
		return f, fmt.Errorf("tenantdbkeys: the verifier file must be one line")
	}
	return f, nil
}
