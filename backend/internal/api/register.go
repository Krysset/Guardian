package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	db "guardian/internal/store"
)

// Registration is what `guardian apps create` reads: the body of POST /api/v1/apps, with the same defaults
// and checks, plus "groups": single-app groups to make for the new app (bound to it for good, and linked).
type Registration struct {
	createAppRequest
	Groups []NewGroup `json:"groups"`
}

// NewGroup is a single-app group of a Registration.
type NewGroup struct {
	Key         string `json:"key"`
	DisplayName string `json:"display_name"`
	Description string `json:"description"`
}

// AppName is the name of the app to register.
func (reg Registration) AppName() string { return reg.Name }

// ParseRegistration reads a registration and checks it as POST /apps does, and that its groups can be made.
func ParseRegistration(ctx context.Context, data []byte) (Registration, error) {
	var reg Registration
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&reg); err != nil {
		return reg, fmt.Errorf("the registration is not valid JSON: %w", err)
	}
	if dec.More() {
		return reg, errors.New("unexpected data after the JSON object")
	}
	if p := reg.prepare(ctx); p != nil {
		return reg, p
	}
	existing, err := db.ListGroups(ctx)
	if err != nil {
		return reg, err
	}
	var keys []string
	for _, g := range reg.Groups {
		if msg := checkNewGroup(g.Key, g.DisplayName, g.Description, ""); msg != "" {
			return reg, fmt.Errorf("group %q: %s", g.Key, msg)
		}
		if slices.Contains(keys, g.Key) || slices.ContainsFunc(existing, func(e db.Group) bool { return e.Key == g.Key }) {
			return reg, fmt.Errorf("group %q: a group with that key already exists", g.Key)
		}
		keys = append(keys, g.Key)
	}
	return reg, nil
}

// Register creates the app of a parsed registration and its groups, all or nothing, with events in the
// same transaction. It returns the app (with the groups linked) and its secret ("" for an app without one).
func Register(ctx context.Context, reg Registration, events ...db.AuditEvent) (db.App, string, error) {
	groups := make([]db.SingleAppGroup, len(reg.Groups))
	for i, g := range reg.Groups {
		groups[i] = db.SingleAppGroup{Key: g.Key, DisplayName: g.DisplayName, Description: g.Description}
	}
	return reg.add(ctx, groups, events...)
}
