package auth

import (
	_ "embed"
	"strings"
)

//go:embed common_passwords.txt
var commonPasswordList string

var commonPasswords = func() map[string]bool {
	m := map[string]bool{}
	for _, line := range strings.Split(commonPasswordList, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			m[line] = true
		}
	}
	return m
}()

// CommonPassword reports whether p is a password an attacker tries first: one from the list of common
// passwords (ignoring case), the username itself, one character repeated, or a plain run of digits or
// letters (1234567890, 9876543210, abcdefghij).
func CommonPassword(p, username string) bool {
	l := strings.ToLower(p)
	if commonPasswords[l] || (username != "" && l == strings.ToLower(username)) {
		return true
	}
	r := []rune(l)
	same, up, down := true, true, true
	for i := 1; i < len(r); i++ {
		same = same && r[i] == r[0]
		up = up && r[i] == r[i-1]+1
		down = down && r[i] == r[i-1]-1
	}
	return same || up || down
}
