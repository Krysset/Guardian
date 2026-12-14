package config

import (
	"bufio"
	"encoding/json"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// chartValues reads the scalar values of the chart's values.yaml as dotted paths ("config.sessions.idleTimeout"),
// enough of YAML for that file: nested maps by indentation, "key: value" lines, comments.
func chartValues(t *testing.T) map[string]string {
	t.Helper()
	f, err := os.Open("../../../charts/guardian/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]string{}
	var path []string
	var indents []int
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "-") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		for len(indents) > 0 && indents[len(indents)-1] >= indent {
			indents, path = indents[:len(indents)-1], path[:len(path)-1]
		}
		key, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if i := strings.Index(value, " #"); i >= 0 {
			value = strings.TrimSpace(value[:i])
		}
		if value == "" {
			path, indents = append(path, key), append(indents, indent)
			continue
		}
		out[strings.Join(append(append([]string{}, path...), key), ".")] = strings.Trim(value, `"`)
	}
	return out
}

// Covers: P14
// The chart writes Guardian's settings out with their real defaults, so values.yaml shows what an install runs
// with. They must stay the defaults Guardian has without them.
func TestTheChartShowsGuardiansOwnDefaults(t *testing.T) {
	setValid(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	v := chartValues(t)
	durations := map[string]time.Duration{
		"config.sessions.idleTimeout":         cfg.SessionIdleTimeout,
		"config.sessions.maxLifetime":         cfg.SessionMaxLifetime,
		"config.accounts.deletionGracePeriod": cfg.DeletionGrace,
		"config.tokens.signingKeyLifetime":    cfg.SigningKeyLifetime,
		"config.tokens.refreshReuseGrace":     cfg.RefreshReuseGrace,
		"config.auditRetention":               cfg.AuditRetention,
		"config.loginLimits.window":           cfg.LoginLimits.Window,
		"database.timeouts.statement":         cfg.DB.Timeouts.Statement,
		"database.timeouts.lock":              cfg.DB.Timeouts.Lock,
		"database.timeouts.idleInTransaction": cfg.DB.Timeouts.IdleInTransaction,
	}
	for key, want := range durations {
		got, err := time.ParseDuration(v[key])
		if err != nil || got != want {
			t.Errorf("values.yaml %s = %q, Guardian's default is %s", key, v[key], want)
		}
	}
	for key, want := range map[string]int{
		"config.loginLimits.perAccountAndIP": cfg.LoginLimits.PerAccountAndIP,
		"config.loginLimits.perIP":           cfg.LoginLimits.PerIP,
		"database.maxConnsPerPod":            cfg.DB.MaxConns,
	} {
		if got, err := strconv.Atoi(v[key]); err != nil || got != want {
			t.Errorf("values.yaml %s = %q, Guardian's default is %d", key, v[key], want)
		}
	}
	for key, want := range map[string]string{
		"config.accounts.requireEmail":             strconv.FormatBool(cfg.Mail.RequireEmail),
		"config.accounts.requireTwoFactorForRoles": strconv.FormatBool(cfg.RequireRoleMFA),
		"config.postQuantumTLS":                    cfg.PostQuantumTLS,
		"config.mail.security":                     "starttls",
	} {
		if v[key] != want {
			t.Errorf("values.yaml %s = %q, Guardian's default is %q", key, v[key], want)
		}
	}
}

// Covers: P14
// config.extraEnv refuses every variable the chart sets itself (values.schema.json), so a setting cannot be
// given twice. The list in the schema is exactly the variables the backend's templates write.
func TestExtraEnvRefusesWhatTheChartSets(t *testing.T) {
	const chart = "../../../charts/guardian/"
	set := map[string]bool{}
	name := regexp.MustCompile(`(?m)^\s*([A-Z][A-Z0-9_]+):\s|- name: ([A-Z][A-Z0-9_]+)`)
	for _, f := range []string{"templates/backend/configmap.yaml", "templates/backend/deployment.yaml", "templates/_helpers.tpl", "templates/_backup.tpl"} {
		b, err := os.ReadFile(chart + f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range name.FindAllStringSubmatch(string(b), -1) {
			set[m[1]+m[2]] = true
		}
	}
	b, err := os.ReadFile(chart + "values.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties struct {
			Config struct {
				Properties struct {
					ExtraEnv struct {
						PropertyNames struct {
							Not struct {
								Enum []string `json:"enum"`
							} `json:"not"`
						} `json:"propertyNames"`
					} `json:"extraEnv"`
				} `json:"properties"`
			} `json:"config"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(b, &schema); err != nil {
		t.Fatal(err)
	}
	refused := map[string]bool{}
	for _, n := range schema.Properties.Config.Properties.ExtraEnv.PropertyNames.Not.Enum {
		refused[n] = true
		if !set[n] {
			t.Errorf("the schema refuses %s in config.extraEnv, but no template sets it", n)
		}
	}
	for n := range set {
		if !refused[n] {
			t.Errorf("the chart sets %s, but the schema lets config.extraEnv set it too", n)
		}
	}
}
