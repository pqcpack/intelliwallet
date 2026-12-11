package controlplane

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // IANA zones for browser-selected presentation timezones on every OS

	"github.com/fswatch-agent/contracts"
	"github.com/fswatch-agent/core"
	"github.com/gin-gonic/gin"
)

// Page size bounds for list endpoints. One extra row is fetched to detect further pages, which
// stays below core.MaxPageSize.
const (
	defaultListLimit = 100
	maxListLimit     = 500
	maxParamLen      = 1024
	maxMultiValues   = 64
)

// errBadFilter marks client errors in filter parameters (HTTP 400).
var errBadFilter = errors.New("invalid filter")

// filterParams reads one QueryFilter from URL query parameters. Each field accepts its canonical
// JSON name plus legacy aliases used by earlier versions of the Activity page and API.
type filterParams struct {
	vals url.Values
	errs []string
}

func (p *filterParams) fail(format string, args ...any) {
	p.errs = append(p.errs, fmt.Sprintf(format, args...))
}

// str returns the first present key's trimmed value.
func (p *filterParams) str(keys ...string) (string, bool) {
	for _, k := range keys {
		if vs, ok := p.vals[k]; ok && len(vs) > 0 {
			v := strings.TrimSpace(vs[0])
			if len(v) > maxParamLen {
				p.fail("%s exceeds %d characters", k, maxParamLen)
				return "", false
			}
			return v, true
		}
	}
	return "", false
}

// multi returns values from repeated keys and comma-separated lists.
func (p *filterParams) multi(keys ...string) ([]string, bool) {
	var out []string
	present := false
	for _, k := range keys {
		vs, ok := p.vals[k]
		if !ok {
			continue
		}
		present = true
		for _, v := range vs {
			for _, part := range strings.Split(v, ",") {
				if part = strings.TrimSpace(part); part != "" {
					out = append(out, part)
				}
			}
		}
	}
	if len(out) > maxMultiValues {
		p.fail("%s accepts at most %d values", keys[0], maxMultiValues)
		return nil, false
	}
	return out, present
}

func (p *filterParams) setStr(dst *string, keys ...string) {
	if v, ok := p.str(keys...); ok {
		*dst = v
	}
}

// setUint validates unsigned integer filters (PID, UID, port...) so malformed input is a 400
// instead of silently matching nothing.
func (p *filterParams) setUint(dst *string, bits int, keys ...string) {
	if v, ok := p.str(keys...); ok {
		if v != "" {
			if _, err := strconv.ParseUint(v, 10, bits); err != nil {
				p.fail("%s must be a non-negative integer", keys[0])
				return
			}
		}
		*dst = v
	}
}

func parseEnumList[T ~string](p *filterParams, valid func(T) bool, dst *[]T, keys ...string) {
	vals, ok := p.multi(keys...)
	if !ok {
		return
	}
	out := make([]T, 0, len(vals))
	for _, v := range vals {
		t := T(strings.ToUpper(v))
		if !valid(t) {
			p.fail("unsupported %s value %q", keys[0], v)
			continue
		}
		out = append(out, t)
	}
	*dst = out
}

// parseFilterValues overlays URL parameters onto base (a saved filter, or the zero filter).
// Only parameters that are present override base fields.
func parseFilterValues(vals url.Values, base contracts.QueryFilter, now time.Time) (contracts.QueryFilter, error) {
	p := &filterParams{vals: vals}
	f := base

	if v, ok := p.str("logic"); ok {
		f.Logic = strings.ToUpper(v)
	}
	// User
	p.setStr(&f.Username, "username", "user")
	p.setUint(&f.UID, 32, "uid")
	p.setUint(&f.GID, 32, "gid")
	p.setStr(&f.WindowsSID, "windows_sid", "sid")
	parseEnumList(p, contracts.ActorType.IsValid, &f.ActorTypes, "actor_types", "actor_type")
	// Process
	p.setStr(&f.ProcessName, "process_name", "process")
	p.setUint(&f.PID, 32, "pid")
	p.setUint(&f.PPID, 32, "ppid")
	p.setStr(&f.Executable, "executable")
	p.setStr(&f.ExecutableHash, "executable_hash")
	p.setStr(&f.SigningID, "signing_id")
	p.setStr(&f.ServiceName, "service_name", "service")
	p.setStr(&f.ApplicationType, "application_type")
	// Remote connection
	p.setStr(&f.RemoteIP, "remote_ip")
	if v, ok := p.str("ip_version"); ok {
		v = strings.ToLower(v)
		if v != "" && v != "ipv4" && v != "ipv6" {
			p.fail("ip_version must be ipv4 or ipv6")
		}
		f.IPVersion = v
	}
	p.setUint(&f.RemotePort, 16, "remote_port")
	parseEnumList(p, contracts.AuthType.IsValid, &f.Protocols, "protocols", "protocol")
	p.setStr(&f.AuthService, "auth_service")
	p.setStr(&f.SessionID, "session_id")
	if v, ok := p.str("origin"); ok {
		v = strings.ToLower(v)
		if v != "" && v != "local" && v != "remote" && v != "unknown" {
			p.fail("origin must be local, remote or unknown")
		}
		f.Origin = v
	}
	// System
	p.setStr(&f.HostID, "host_id", "host")
	p.setStr(&f.AgentID, "agent_id")
	p.setStr(&f.OS, "os")
	p.setStr(&f.OSVersion, "os_version")
	p.setStr(&f.KernelVersion, "kernel_version")
	p.setStr(&f.SourceBackend, "source_backend", "backend")
	p.setStr(&f.FileSystem, "filesystem_type")
	p.setStr(&f.VolumeID, "volume_id")
	// Filesystem
	p.setStr(&f.ProtectedRoot, "protected_root")
	p.setStr(&f.Directory, "directory", "dir")
	p.setStr(&f.PathContains, "path_contains", "path")
	p.setStr(&f.PathPrefix, "path_prefix")
	p.setStr(&f.FileExtension, "file_extension", "ext")
	if v, ok := p.str("object_type"); ok {
		ot := contracts.ObjectType(strings.ToUpper(v))
		if v != "" && !ot.IsValid() {
			p.fail("unsupported object_type %q", v)
		}
		f.ObjectType = ot
	}
	for _, sz := range []struct {
		key string
		dst **int64
	}{{"min_file_size", &f.MinFileSize}, {"max_file_size", &f.MaxFileSize}} {
		if v, ok := p.str(sz.key); ok {
			if v == "" {
				*sz.dst = nil
				continue
			}
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				p.fail("%s must be a non-negative byte count", sz.key)
				continue
			}
			*sz.dst = &n
		}
	}
	p.setStr(&f.FileHash, "file_hash")
	p.setStr(&f.MountPoint, "mount_point")
	p.setStr(&f.ProcessKey, "process_key")
	p.setStr(&f.ActorKey, "actor_key")
	p.setStr(&f.SessionKey, "session_key")
	// Operation / event / result / severity / workflow
	parseEnumList(p, contracts.Operation.IsValid, &f.Operations, "operations", "operation")
	if v, ok := p.str("event_phase", "phase"); ok {
		ph := contracts.EventPhase(strings.ToUpper(v))
		if v != "" && !ph.IsValid() {
			p.fail("unsupported event_phase %q", v)
		}
		f.EventPhase = ph
	}
	if v, ok := p.str("event_category", "category"); ok {
		v = strings.ToLower(v)
		if v != "" && !core.IsValidEventCategory(v) {
			p.fail("unsupported event_category %q", v)
		}
		f.EventCategory = v
	}
	parseEnumList(p, contracts.Outcome.IsValid, &f.Outcomes, "outcomes", "outcome")
	parseEnumList(p, contracts.Severity.IsValid, &f.Severities, "severities")
	// "severity" keeps its original meaning: at or above the given level.
	if v, ok := p.str("min_severity", "severity"); ok {
		sv := contracts.Severity(strings.ToUpper(v))
		if v != "" && !sv.IsValid() {
			p.fail("unsupported severity %q", v)
		}
		f.MinSeverity = sv
	}
	parseEnumList(p, contracts.AlertStatus.IsValid, &f.AlertStatuses, "alert_statuses", "status")
	p.setStr(&f.RuleName, "rule_name", "rule")
	p.setStr(&f.CorrelationID, "correlation_id")
	p.setStr(&f.EventID, "event_id")
	p.setStr(&f.Search, "search", "q")

	// Time: presentation timezone, presets, custom ranges.
	if v, ok := p.str("timezone", "tz"); ok {
		f.Timezone = v
	}
	loc := time.UTC
	if f.Timezone != "" {
		l, err := time.LoadLocation(f.Timezone)
		if err != nil {
			p.fail("unknown timezone %q", f.Timezone)
		} else {
			loc = l
		}
	}
	if v, ok := p.str("time_preset", "window"); ok {
		v = strings.ToLower(v)
		if v != "" && v != "custom" && !core.IsValidTimePreset(v) {
			p.fail("unsupported time_preset %q", v)
		}
		f.TimePreset = v
		if v != "custom" {
			// A preset replaces any saved explicit range.
			f.Since, f.Until = nil, nil
		}
	}
	for _, tb := range []struct {
		key string
		dst **time.Time
	}{{"since", &f.Since}, {"until", &f.Until}} {
		if v, ok := p.str(tb.key); ok {
			if v == "" {
				*tb.dst = nil
				continue
			}
			t, err := parseTimeIn(v, loc)
			if err != nil {
				p.fail("%s: %v", tb.key, err)
				continue
			}
			*tb.dst = &t
		}
	}
	if f.Since != nil || f.Until != nil {
		if f.TimePreset == "" {
			f.TimePreset = "custom"
		}
	}
	// Calendar presets follow the presentation timezone, not UTC midnight.
	if f.TimePreset == "today" || f.TimePreset == "yesterday" {
		ln := now.In(loc)
		start := time.Date(ln.Year(), ln.Month(), ln.Day(), 0, 0, 0, 0, loc)
		end := now
		if f.TimePreset == "yesterday" {
			end = start.Add(-time.Nanosecond)
			start = start.AddDate(0, 0, -1)
		}
		s, e := start.UTC(), end.UTC()
		f.Since, f.Until = &s, &e
	}

	// Paging
	if v, ok := p.str("after_id"); ok && v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			p.fail("after_id must be a non-negative integer")
		}
		f.AfterID = n
	}
	f.Limit = defaultListLimit
	if v, ok := p.str("limit"); ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			p.fail("limit must be a positive integer")
		} else {
			f.Limit = min(n, maxListLimit)
		}
	}
	f.Offset = 0
	if v, ok := p.str("offset"); ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			p.fail("offset must be a non-negative integer")
		} else {
			f.Offset = n
		}
	}
	f.Desc = true

	if len(p.errs) > 0 {
		return f, fmt.Errorf("%w: %s", errBadFilter, strings.Join(p.errs, "; "))
	}
	if err := core.ValidateQueryFilter(f); err != nil {
		return f, fmt.Errorf("%w: %v", errBadFilter, err)
	}
	return f, nil
}

// parseTimeIn accepts RFC3339 timestamps, or browser datetime-local values interpreted in loc.
func parseTimeIn(v string, loc *time.Location) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
		return t.UTC(), nil
	}
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, v, loc); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized time %q (use RFC3339 or YYYY-MM-DDTHH:MM)", v)
}

// parseQueryFilter builds the request's validated filter. When saved_filter names a saved filter
// the caller may read, it is the base and explicit parameters override it.
func (s *Server) parseQueryFilter(c *gin.Context) (contracts.QueryFilter, *contracts.SavedFilter, error) {
	vals := c.Request.URL.Query()
	var base contracts.QueryFilter
	var saved *contracts.SavedFilter
	if id := strings.TrimSpace(vals.Get("saved_filter")); id != "" {
		sess := getSession(c)
		sf, err := s.store.GetSavedFilter(c.Request.Context(), id, sess.Username, sess.Role == contracts.RoleAdministrator)
		if err != nil {
			return contracts.QueryFilter{}, nil, fmt.Errorf("%w: saved filter not found", errBadFilter)
		}
		base = sf.Filter
		saved = &sf
	}
	f, err := parseFilterValues(vals, base, time.Now().UTC())
	return f, saved, err
}

// parseQueryValues parses a bounded URL-encoded filter definition.
func parseQueryValues(q string) (url.Values, error) {
	q = strings.TrimPrefix(strings.TrimSpace(q), "?")
	if len(q) > 16*1024 {
		return nil, fmt.Errorf("%w: filter query too long", errBadFilter)
	}
	vals, err := url.ParseQuery(q)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errBadFilter, err)
	}
	return vals, nil
}

// filterQueryString re-encodes the request's filter parameters (without paging), for pagination
// links, SSE stream URLs and export requests.
func filterQueryString(vals url.Values, drop ...string) string {
	out := url.Values{}
	skip := map[string]bool{"offset": true, "after_id": true}
	for _, d := range drop {
		skip[d] = true
	}
	for k, vs := range vals {
		if skip[k] {
			continue
		}
		for _, v := range vs {
			if strings.TrimSpace(v) != "" {
				out.Add(k, v)
			}
		}
	}
	return out.Encode()
}
