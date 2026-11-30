package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strings"
	"time"
)

// Email sends events over SMTP. Port 465 uses implicit TLS; other ports use
// STARTTLS when the server offers it.
type Email struct {
	Host     string
	Port     string
	Username string
	Password string
	From     string
	To       []string
	// TLSConfig is used for TLS; nil means verify against Host.
	TLSConfig *tls.Config
}

func (Email) Name() string { return "email" }

func (m Email) tlsConfig() *tls.Config {
	if m.TLSConfig != nil {
		return m.TLSConfig
	}
	return &tls.Config{ServerName: m.Host, MinVersion: tls.VersionTLS12}
}

func (m Email) Send(ctx context.Context, e Event) error {
	if m.Host == "" || m.From == "" || len(m.To) == 0 {
		return errors.New("email: host, from and to are required")
	}
	port := m.Port
	if port == "" {
		port = "587"
	}
	addr := net.JoinHostPort(m.Host, port)
	d := net.Dialer{Timeout: 15 * time.Second}

	var conn net.Conn
	var err error
	if port == "465" {
		conn, err = tls.DialWithDialer(&d, "tcp", addr, m.tlsConfig())
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	}
	c, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()

	if port != "465" {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(m.tlsConfig()); err != nil {
				return fmt.Errorf("starttls: %w", err)
			}
		}
	}
	if m.Username != "" {
		// net/smtp refuses PLAIN auth without TLS, except to localhost.
		if err := c.Auth(smtp.PlainAuth("", m.Username, m.Password, m.Host)); err != nil {
			return fmt.Errorf("auth: %w", err)
		}
	}
	if err := c.Mail(m.From); err != nil {
		return err
	}
	for _, to := range m.To {
		if err := c.Rcpt(to); err != nil {
			return fmt.Errorf("rcpt %s: %w", to, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(buildMessage(m.From, m.To, e)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func buildMessage(from string, to []string, e Event) []byte {
	subject, body := PlainText(e)
	prefix := "[hafleet] "
	if e.Level == "crit" && e.Kind != KindResolved {
		prefix = "[hafleet CRITICAL] "
	}
	var b strings.Builder
	t := e.Time
	if t.IsZero() {
		t = time.Now()
	}
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(to, ", "))
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", prefix+subject))
	fmt.Fprintf(&b, "Date: %s\r\n", t.Format(time.RFC1123Z))
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n\r\n")
	// net/smtp's data writer does the SMTP dot-stuffing.
	for _, line := range strings.Split(body, "\n") {
		b.WriteString(line + "\r\n")
	}
	return []byte(b.String())
}
