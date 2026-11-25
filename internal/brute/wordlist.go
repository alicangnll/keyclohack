package brute

import (
	"embed"
	"fmt"
	"os"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/config"
)

// The canonical wordlists are deliberately short. They are embedded into the
// binary and identical copies are kept in the repository root under wordlists/
// so operators can review and customise them (see brute.user_wordlist and
// brute.password_wordlist). TestRepoWordlistsInSync keeps the copies honest.
//
//go:embed wordlists/users.txt wordlists/passwords.txt
var wordlistFS embed.FS

const (
	embeddedUsersFile     = "wordlists/users.txt"
	embeddedPasswordsFile = "wordlists/passwords.txt"
)

// loadWordlists resolves the usernames and passwords for one run.
//
// Precedence per list: explicit entries (Users/Passwords) > custom file
// (UserWordlist/PasswordWordlist) > embedded defaults.
func loadWordlists(opts config.BruteOptions) ([]string, []string, error) {
	users, err := loadUsers(opts)
	if err != nil {
		return nil, nil, err
	}
	passwords, err := loadPasswords(opts)
	if err != nil {
		return nil, nil, err
	}
	if len(users) == 0 {
		return nil, nil, fmt.Errorf("brute: no usernames available")
	}
	if len(passwords) == 0 {
		return nil, nil, fmt.Errorf("brute: no passwords available")
	}
	return users, passwords, nil
}

func loadUsers(opts config.BruteOptions) ([]string, error) {
	if list := cleanWordlist(opts.Users, true); len(list) > 0 {
		return list, nil
	}
	if path := strings.TrimSpace(opts.UserWordlist); path != "" {
		list, err := readWordlistFile(path, true)
		if err != nil {
			return nil, fmt.Errorf("brute: user wordlist: %w", err)
		}
		if len(list) == 0 {
			return nil, fmt.Errorf("brute: user wordlist %q contains no usable entries", path)
		}
		return list, nil
	}
	return readEmbeddedWordlist(embeddedUsersFile, true)
}

func loadPasswords(opts config.BruteOptions) ([]string, error) {
	if list := cleanWordlist(opts.Passwords, false); len(list) > 0 {
		return list, nil
	}
	if path := strings.TrimSpace(opts.PasswordWordlist); path != "" {
		list, err := readWordlistFile(path, false)
		if err != nil {
			return nil, fmt.Errorf("brute: password wordlist: %w", err)
		}
		if len(list) == 0 {
			return nil, fmt.Errorf("brute: password wordlist %q contains no usable entries", path)
		}
		return list, nil
	}
	return readEmbeddedWordlist(embeddedPasswordsFile, false)
}

func readEmbeddedWordlist(name string, fold bool) ([]string, error) {
	data, err := wordlistFS.ReadFile(name)
	if err != nil {
		return nil, fmt.Errorf("brute: read embedded wordlist %s: %w", name, err)
	}
	list := cleanWordlist(strings.Split(string(data), "\n"), fold)
	if len(list) == 0 {
		return nil, fmt.Errorf("brute: embedded wordlist %s is empty", name)
	}
	return list, nil
}

func readWordlistFile(path string, fold bool) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return cleanWordlist(strings.Split(string(data), "\n"), fold), nil
}

// cleanWordlist trims entries, drops blank lines and "#" comments, removes
// duplicates and, when fold is true, compares case-insensitively so "Admin"
// and "admin" are only tried once.
func cleanWordlist(in []string, fold bool) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, entry := range in {
		entry = strings.TrimSpace(entry)
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}
		key := entry
		if fold {
			key = strings.ToLower(entry)
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, entry)
	}
	return out
}
