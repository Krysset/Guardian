package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"guardian/internal/api"
	"guardian/internal/config"
	db "guardian/internal/store"
)

// guardian apps create registers an app from a file, for setups that are scripted rather than clicked: the
// local stack registers its sample app with it (docker-compose.yml). The file is the body of
// POST /api/v1/apps (docs/INTEGRATION.md), with the same defaults and checks, plus optional "groups":
// single-app groups to make for the app, [{"key", "display_name", "description"}].
//
// Like the other runbook commands it is a dry run without --execute and needs --reason; the registration
// is audited as done from the command line.

const appsUsage = `usage:
  guardian apps create --file PATH [--if-missing] [--credentials-file PATH] [--execute --reason TEXT]

--file is the body of POST /api/v1/apps, plus optional "groups" (single-app groups to make for the app);
"-" reads it from stdin.
--if-missing does nothing, successfully, when an app with that name exists.
--credentials-file writes CLIENT_ID=... and CLIENT_SECRET=... there (mode 0600) instead of printing the
secret. Without --execute, the command only checks the file and shows what it would do.`

func runAppsCommand(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, loadConfig func() (config.Config, error)) int {
	c := cli{stderr, appsUsage}
	if len(args) < 2 || args[1] != "create" {
		return c.usage("")
	}
	fs := newFlags("apps create")
	var (
		ch                change
		file, credentials string
		ifMissing         bool
	)
	fs.StringVar(&file, "file", "", "")
	fs.StringVar(&credentials, "credentials-file", "", "")
	fs.BoolVar(&ifMissing, "if-missing", false, "")
	ch.flags(fs, false)
	if err := fs.Parse(args[2:]); err != nil {
		return c.usage(err.Error())
	}
	switch {
	case fs.NArg() > 0:
		return c.usage("unexpected arguments: " + strings.Join(fs.Args(), " "))
	case file == "":
		return c.usage("--file is required")
	}
	if msg := ch.problem(); msg != "" {
		return c.usage(msg)
	}
	var data []byte
	var err error
	if file == "-" {
		data, err = io.ReadAll(io.LimitReader(stdin, 1<<20))
	} else {
		data, err = os.ReadFile(file)
	}
	if err != nil {
		return c.fail(err)
	}

	cfg, err := loadConfig()
	if err != nil {
		return c.fail(fmt.Errorf("invalid configuration: %w", err))
	}
	if _, _, err := connect(cfg); err != nil {
		return c.fail(err)
	}
	return createApp(ctx, c, ch, data, ifMissing, credentials, stdout)
}

// createApp registers the app of a registration file (apps create).
func createApp(ctx context.Context, c cli, ch change, data []byte, ifMissing bool, credentials string, stdout io.Writer) int {
	// Before the file is checked: on a rerun its groups exist already, which would fail the check.
	if ifMissing {
		var name struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(data, &name); err == nil {
			if app, found, err := appNamed(ctx, name.Name); err != nil {
				return c.fail(err)
			} else if found {
				// The secret is shown only when the app is made: without the file it wrote then, whatever
				// runs with these credentials cannot start, and saying "nothing changed" would hide that.
				if credentials != "" {
					if _, err := os.Stat(credentials); err != nil {
						return c.fail(fmt.Errorf("the app %q exists, but its credentials file %s does not (%v): rotate its secret in the "+
							"management UI and write the file by hand, or delete the app so the next run makes it again", app.Name, credentials, err))
					}
				}
				fmt.Fprintf(c.stderr, "The app %q exists already (client id %s); nothing changed.\n", app.Name, app.ClientID)
				return 0
			}
		}
	}
	reg, err := api.ParseRegistration(ctx, data)
	if err != nil {
		return c.fail(err)
	}
	if !ch.execute {
		fmt.Fprintf(c.stderr, "Dry run: the file is valid. The app %q would be created", reg.AppName())
		if len(reg.Groups) > 0 {
			keys := make([]string, len(reg.Groups))
			for i, g := range reg.Groups {
				keys[i] = g.Key
			}
			fmt.Fprintf(c.stderr, ", with the groups %s", strings.Join(keys, ", "))
		}
		fmt.Fprintln(c.stderr, ".")
		return 0
	}
	app, secret, err := api.Register(ctx, reg, ch.event("app.created", map[string]any{"name": reg.AppName(), "groups": len(reg.Groups)}))
	if err != nil {
		return c.fail(err)
	}
	if credentials != "" {
		content := "CLIENT_ID=" + app.ClientID + "\n"
		if secret != "" {
			content += "CLIENT_SECRET=" + secret + "\n"
		}
		if err := writePrivate(credentials, []byte(content)); err != nil {
			return c.fail(fmt.Errorf("the app was created, but its credentials could not be written: %w", err))
		}
		fmt.Fprintf(c.stderr, "Created the app %q; its client id and secret are in %s.\n", app.Name, credentials)
		fmt.Fprintln(stdout, app.ClientID)
		return 0
	}
	fmt.Fprintf(c.stderr, "Created the app %q. The secret is shown only this once.\n", app.Name)
	fmt.Fprintln(stdout, "client_id="+app.ClientID)
	if secret != "" {
		fmt.Fprintln(stdout, "client_secret="+secret)
	}
	return 0
}

// appNamed finds an app by its name.
func appNamed(ctx context.Context, name string) (db.App, bool, error) {
	apps, err := db.GetApps(ctx)
	if err != nil {
		return db.App{}, false, err
	}
	for _, a := range apps {
		if a.Name == name {
			return a, true, nil
		}
	}
	return db.App{}, false, nil
}

// writePrivate writes a file only its owner may read: through a new file in the same directory (made 0600,
// whatever the umask) renamed over the target, so an existing file's wider mode is never kept and nobody
// can read a half-written one.
func writePrivate(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".guardian-credentials-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // after a rename, there is nothing left to remove
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
