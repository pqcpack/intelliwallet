package core

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/smtp"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fswatch-agent/contracts"
	"github.com/google/uuid"
)

// AlertDispatcher handles bounded rate-limited delivery with exponential backoff retries
// across SMTP, HTTPS Webhook, Syslog over TLS, and local SIEM JSON log files.
type AlertDispatcher struct {
	cfg        contracts.AlertingConfig
	store      *Store
	metrics    *Metrics
	httpClient *http.Client
	tlsConfig  *tls.Config

	rateMu    sync.Mutex
	sentTimes []time.Time

	logMu sync.Mutex
}

// NewAlertDispatcher initializes notification transport clients.
func NewAlertDispatcher(cfg contracts.AlertingConfig, store *Store, metrics *Metrics) (*AlertDispatcher, error) {
	timeout := cfg.Webhook.Timeout.Duration
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	httpClient := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: cfg.Webhook.InsecureSkipVerify,
			},
		},
	}

	var syslogTLS *tls.Config
	if cfg.Syslog.Enabled {
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: cfg.Syslog.InsecureSkipVerify,
		}
		if cfg.Syslog.CAFile != "" {
			caPEM, err := os.ReadFile(cfg.Syslog.CAFile)
			if err != nil {
				return nil, fmt.Errorf("read syslog ca_file: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return nil, fmt.Errorf("invalid PEM in syslog ca_file %s", cfg.Syslog.CAFile)
			}
			tlsCfg.RootCAs = pool
		}
		if cfg.Syslog.CertFile != "" && cfg.Syslog.KeyFile != "" {
			cert, err := tls.LoadX509KeyPair(cfg.Syslog.CertFile, cfg.Syslog.KeyFile)
			if err != nil {
				return nil, fmt.Errorf("load syslog client cert: %w", err)
			}
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
		syslogTLS = tlsCfg
	}

	return &AlertDispatcher{
		cfg:        cfg,
		store:      store,
		metrics:    metrics,
		httpClient: httpClient,
		tlsConfig:  syslogTLS,
	}, nil
}

// Dispatch persists the alert and delivers it to all configured channels asynchronously/retry-safe.
// Delivery failures are logged and tracked in SQLite and never stop event collection.
func (d *AlertDispatcher) Dispatch(ctx context.Context, alert contracts.Alert) {
	if d == nil || !d.cfg.Enabled {
		return
	}
	if d.store != nil {
		if suppressed, _ := PersistAlert(ctx, d.store, d.metrics, alert); suppressed {
			return
		}
	}
	if !d.allowRateLimit(time.Now()) {
		if d.metrics != nil {
			d.metrics.AlertsRateLimited.Add(1)
		}
		if d.store != nil {
			_ = d.store.UpsertDelivery(ctx, contracts.DeliveryRecord{
				DeliveryID: alert.AlertID + ":rate_limited",
				AlertID:    alert.AlertID,
				Channel:    "notifications",
				Status:     "RATE_LIMITED",
				LastError:  fmt.Sprintf("global notification rate limit of %d/min reached; alert recorded in-app only", d.cfg.RateLimitPerMin),
				UpdatedAt:  time.Now().UTC(),
			})
		}
		return
	}

	// Each destination is delivered independently and concurrently so one unavailable channel
	// (with its retries/backoff) never delays or stops another.
	var wg sync.WaitGroup
	deliver := func(channel string, fn func(context.Context) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.deliverWithRetry(ctx, alert, channel, fn)
		}()
	}
	if d.cfg.LocalSIEMLog != "" {
		deliver("siem_log", func(context.Context) error { return d.writeLocalSIEM(alert) })
	}
	if d.cfg.Webhook.Enabled {
		deliver("webhook", func(c context.Context) error { return d.sendWebhook(c, alert) })
	}
	if d.cfg.Syslog.Enabled {
		deliver("syslog_tls", func(c context.Context) error { return d.sendSyslogTLS(c, alert) })
	}
	if d.cfg.Email.Enabled {
		deliver("smtp", func(c context.Context) error { return d.sendSMTP(c, alert) })
	}
	wg.Wait()
}

// PersistAlert records an alert in SQLite before any notification is attempted (the database is the
// authoritative alert record). When an administrator has an active suppression for the same
// rule/path/actor, the new evidence is attached to the suppressed alert instead and suppressed is
// true: events stay stored and no notification is sent.
func PersistAlert(ctx context.Context, store *Store, metrics *Metrics, alert contracts.Alert) (suppressed bool, err error) {
	if suppressedID, ok := store.FindActiveSuppression(ctx, alert); ok {
		if merged, mErr := store.MergeAlertEvents(ctx, suppressedID, alert.EventIDs, alert.GroupedCount); mErr == nil && merged {
			if metrics != nil {
				metrics.AlertsSuppressed.Add(1)
			}
			return true, nil
		}
	}
	if err := store.SaveAlert(ctx, alert); err != nil {
		if metrics != nil {
			metrics.AlertPersistFailed.Add(1)
		}
		return false, err
	}
	now := time.Now().UTC()
	_ = store.UpsertDelivery(ctx, contracts.DeliveryRecord{
		DeliveryID:  alert.AlertID + ":in_app",
		AlertID:     alert.AlertID,
		Channel:     "in_app",
		Status:      "DELIVERED",
		Attempts:    1,
		DeliveredAt: &now,
		UpdatedAt:   now,
	})
	return false, nil
}

func (d *AlertDispatcher) allowRateLimit(now time.Time) bool {
	limit := d.cfg.RateLimitPerMin
	if limit <= 0 {
		return true
	}
	d.rateMu.Lock()
	defer d.rateMu.Unlock()
	cutoff := now.Add(-time.Minute)
	kept := d.sentTimes[:0]
	for _, t := range d.sentTimes {
		if !t.Before(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= limit {
		d.sentTimes = kept
		return false
	}
	d.sentTimes = append(kept, now)
	return true
}

func (d *AlertDispatcher) deliverWithRetry(ctx context.Context, alert contracts.Alert, channel string, fn func(context.Context) error) {
	maxRetries := d.cfg.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	}
	backoff := d.cfg.InitialBackoff.Duration
	if backoff <= 0 {
		backoff = 500 * time.Millisecond
	}
	maxBackoff := d.cfg.MaxBackoff.Duration
	if maxBackoff <= 0 {
		maxBackoff = 30 * time.Second
	}

	deliveryID := uuid.NewString()
	var lastErr error
	for attempt := 1; attempt <= maxRetries+1; attempt++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		err := fn(ctx)
		if err == nil {
			now := time.Now().UTC()
			if d.store != nil {
				_ = d.store.UpsertDelivery(ctx, contracts.DeliveryRecord{
					DeliveryID:  deliveryID,
					AlertID:     alert.AlertID,
					Channel:     channel,
					Status:      "DELIVERED",
					Attempts:    attempt,
					DeliveredAt: &now,
					UpdatedAt:   now,
				})
			}
			if d.metrics != nil {
				d.metrics.AlertsDelivered.Add(1)
			}
			return
		}
		lastErr = err
		if d.store != nil {
			_ = d.store.UpsertDelivery(ctx, contracts.DeliveryRecord{
				DeliveryID: deliveryID,
				AlertID:    alert.AlertID,
				Channel:    channel,
				Status:     "RETRYING",
				Attempts:   attempt,
				LastError:  err.Error(),
				UpdatedAt:  time.Now().UTC(),
			})
		}
		if attempt > maxRetries {
			break
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			lastErr = ctx.Err()
		case <-timer.C:
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}

	if d.store != nil {
		errMsg := ""
		if lastErr != nil {
			errMsg = lastErr.Error()
		}
		_ = d.store.UpsertDelivery(context.Background(), contracts.DeliveryRecord{
			DeliveryID: deliveryID,
			AlertID:    alert.AlertID,
			Channel:    channel,
			Status:     "FAILED",
			Attempts:   maxRetries + 1,
			LastError:  errMsg,
			UpdatedAt:  time.Now().UTC(),
		})
	}
	if d.metrics != nil {
		d.metrics.AlertsFailed.Add(1)
	}
}

func (d *AlertDispatcher) writeLocalSIEM(alert contracts.Alert) error {
	if dir := filepath.Dir(d.cfg.LocalSIEMLog); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	line, err := json.Marshal(alert)
	if err != nil {
		return err
	}
	d.logMu.Lock()
	defer d.logMu.Unlock()
	f, err := os.OpenFile(d.cfg.LocalSIEMLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

func (d *AlertDispatcher) sendWebhook(ctx context.Context, alert contracts.Alert) error {
	body, err := json.Marshal(alert)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.cfg.Webhook.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if d.cfg.Webhook.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+d.cfg.Webhook.BearerToken)
	}
	if d.cfg.Webhook.HMACSecret != "" {
		mac := hmac.New(sha256.New, []byte(d.cfg.Webhook.HMACSecret))
		mac.Write(body)
		req.Header.Set("X-FSWatch-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook status %d", resp.StatusCode)
	}
	return nil
}

func (d *AlertDispatcher) sendSyslogTLS(ctx context.Context, alert contracts.Alert) error {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config:    d.tlsConfig,
	}
	conn, err := dialer.DialContext(ctx, "tcp", d.cfg.Syslog.Address)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))

	host, _ := os.Hostname()
	if host == "" {
		host = "unknown"
	}
	pri := d.cfg.Syslog.Facility*8 + severityToSyslog(alert.Severity)
	app := d.cfg.Syslog.AppName
	if app == "" {
		app = "fswatch-agent"
	}
	payload, _ := json.Marshal(alert)
	msg := fmt.Sprintf("<%d>1 %s %s %s - %s - %s\n",
		pri, time.Now().UTC().Format(time.RFC3339Nano), host, app, alert.RuleName, string(payload))
	_, err = conn.Write([]byte(msg))
	return err
}

func (d *AlertDispatcher) sendSMTP(ctx context.Context, alert contracts.Alert) error {
	addr := fmt.Sprintf("%s:%d", d.cfg.Email.Host, d.cfg.Email.Port)
	serverName := d.cfg.Email.ServerName
	if serverName == "" {
		serverName = d.cfg.Email.Host
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var (
		conn net.Conn
		err  error
	)
	if d.cfg.Email.UseTLS {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12})
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	c, err := smtp.NewClient(conn, serverName)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer c.Close()

	if !d.cfg.Email.UseTLS && d.cfg.Email.UseSTARTTLS {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(&tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12}); err != nil {
				return err
			}
		}
	}
	if d.cfg.Email.Username != "" {
		auth := smtp.PlainAuth("", d.cfg.Email.Username, d.cfg.Email.Password, serverName)
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	from := d.cfg.Email.From
	if from == "" {
		from = d.cfg.Email.Username
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, rcpt := range d.cfg.Email.Recipients {
		if err := c.Rcpt(rcpt); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: [fswatch-agent %s] %s on %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\nAlertID: %s\r\nCorrelationID: %s\r\nActor: %s\r\nOutcome: %s\r\n",
		from, strings.Join(d.cfg.Email.Recipients, ", "), alert.Severity, alert.Operation, alert.Path,
		alert.Summary, alert.AlertID, alert.CorrelationID, alert.Actor, alert.Outcome,
	)
	if _, err := w.Write([]byte(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func severityToSyslog(s contracts.Severity) int {
	switch s {
	case contracts.SeverityCritical:
		return 2
	case contracts.SeverityHigh:
		return 3
	case contracts.SeverityMedium:
		return 4
	case contracts.SeverityLow:
		return 5
	default:
		return 6
	}
}
