package notification

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"net/smtp"
	"net/url"
	"strings"
	"time"
)

type SMTPPasswordResetNotifierConfig struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
	UseTLS   bool
	BaseURL  string
}

type SMTPPasswordResetNotifier struct {
	cfg    SMTPPasswordResetNotifierConfig
	logger *slog.Logger
}

func NewSMTPPasswordResetNotifier(cfg SMTPPasswordResetNotifierConfig, logger *slog.Logger) *SMTPPasswordResetNotifier {
	return &SMTPPasswordResetNotifier{
		cfg:    cfg,
		logger: logger,
	}
}

func (n *SMTPPasswordResetNotifier) NotifyPasswordReset(ctx context.Context, email string, token string) {
	if err := n.send(ctx, email, token); err != nil {
		n.logger.Error("failed to send password reset email", "error", err)
	}
}

func (n *SMTPPasswordResetNotifier) send(ctx context.Context, email string, token string) error {
	from, err := mail.ParseAddress(n.cfg.From)
	if err != nil {
		return fmt.Errorf("parse SMTP_FROM: %w", err)
	}

	to, err := mail.ParseAddress(email)
	if err != nil {
		return fmt.Errorf("parse password reset recipient: %w", err)
	}

	addr := net.JoinHostPort(n.cfg.Host, fmt.Sprintf("%d", n.cfg.Port))
	dialer := net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("connect smtp server: %w", err)
	}
	defer conn.Close()

	client, err := smtp.NewClient(conn, n.cfg.Host)
	if err != nil {
		return fmt.Errorf("create smtp client: %w", err)
	}
	defer client.Close()

	if n.cfg.UseTLS {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return fmt.Errorf("smtp server does not support STARTTLS")
		}

		tlsConfig := &tls.Config{
			ServerName: n.cfg.Host,
			MinVersion: tls.VersionTLS12,
		}
		if err := client.StartTLS(tlsConfig); err != nil {
			return fmt.Errorf("start tls: %w", err)
		}
	}

	if n.cfg.Username != "" {
		auth := smtp.PlainAuth("", n.cfg.Username, n.cfg.Password, n.cfg.Host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}

	if err := client.Mail(from.Address); err != nil {
		return fmt.Errorf("smtp mail from: %w", err)
	}

	if err := client.Rcpt(to.Address); err != nil {
		return fmt.Errorf("smtp rcpt to: %w", err)
	}

	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}

	if _, err := writer.Write([]byte(passwordResetEmailMessage(from.String(), to.String(), token, n.cfg.BaseURL))); err != nil {
		_ = writer.Close()
		return fmt.Errorf("write smtp message: %w", err)
	}

	if err := writer.Close(); err != nil {
		return fmt.Errorf("close smtp message: %w", err)
	}

	if err := client.Quit(); err != nil {
		return fmt.Errorf("smtp quit: %w", err)
	}

	return nil
}

func passwordResetEmailMessage(from string, to string, token string, baseURL string) string {
	resetURL := passwordResetURL(baseURL, token)
	body := "A password reset was requested for your account.\r\n\r\n" +
		"Use this link to reset your password:\r\n" +
		resetURL + "\r\n\r\n" +
		"This link expires soon. If you did not request a password reset, ignore this email.\r\n"

	return strings.Join([]string{
		"From: " + from,
		"To: " + to,
		"Subject: Password reset request",
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"",
		body,
	}, "\r\n")
}

func passwordResetURL(baseURL string, token string) string {
	resetURL := baseURL + "?token=" + url.QueryEscape(token)
	if parsed, err := url.Parse(baseURL); err == nil {
		query := parsed.Query()
		query.Set("token", token)
		parsed.RawQuery = query.Encode()
		resetURL = parsed.String()
	}

	return resetURL
}
