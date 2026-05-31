package service

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/MatveySaduhin/easy_auth/internal/domain"
	"github.com/MatveySaduhin/easy_auth/internal/repository"
)

const (
	securitySummaryLookback  = 24 * time.Hour
	securitySummaryMaxEvents = 500

	failedLoginWindow          = 15 * time.Minute
	passwordResetRequestWindow = time.Hour
)

const (
	eventLoginFailed            = "user.login_failed"
	eventLoginSuccess           = "user.login_success"
	eventPasswordResetRequested = "password.reset_requested"
	eventPasswordResetCompleted = "password.reset_completed"
	eventLogoutAll              = "user.logout_all"
)

type ListSecuritySummaryInput struct {
	UserID string
}

type SecuritySummary struct {
	Score              int
	RiskLevel          string
	Lookback           string
	GeneratedAt        time.Time
	AnalyzedEventCount int
	EventsTruncated    bool
	Signals            []SecuritySignal
}

type SecuritySignal struct {
	Code        string
	Severity    string
	Weight      int
	Description string
	Evidence    map[string]any
}

type SecurityReport struct {
	Overview           string
	Explanation        string
	RecommendedActions []string
}

func (s *AuthService) ListSecuritySummary(ctx context.Context, input ListSecuritySummaryInput) (SecuritySummary, error) {
	now := s.now().UTC()
	since := now.Add(-securitySummaryLookback)

	events, err := s.audit.ListRecentForUser(ctx, input.UserID, since, securitySummaryMaxEvents)
	if err != nil {
		return SecuritySummary{}, err
	}

	summary := AnalyzeSecuritySummary(events, now)
	summary.EventsTruncated = len(events) == securitySummaryMaxEvents

	return summary, nil
}

func (s *AuthService) GenerateSecurityReport(ctx context.Context, input ListSecuritySummaryInput) (SecuritySummary, SecurityReport, error) {
	if err := s.checkRateLimit(ctx, repository.RateLimitActionSecurityReport, repository.RateLimitScopeUser, input.UserID, s.rateLimit.SecurityReportUserMax, s.rateLimit.SecurityReportUserWindow); err != nil {
		return SecuritySummary{}, SecurityReport{}, err
	}

	summary, err := s.ListSecuritySummary(ctx, input)
	if err != nil {
		return SecuritySummary{}, SecurityReport{}, err
	}

	if s.reportGenerator == nil {
		return SecuritySummary{}, SecurityReport{}, ErrAIUnavailable
	}

	report, err := s.reportGenerator.GenerateSecurityReport(ctx, summary)
	if err != nil {
		return SecuritySummary{}, SecurityReport{}, fmt.Errorf("%w: %v", ErrAIUnavailable, err)
	}

	if report.RecommendedActions == nil {
		report.RecommendedActions = []string{}
	}

	return summary, report, nil
}

func AnalyzeSecuritySummary(events []domain.AuditEvent, generatedAt time.Time) SecuritySummary {
	generatedAt = generatedAt.UTC()
	since := generatedAt.Add(-securitySummaryLookback)

	filtered := make([]domain.AuditEvent, 0, len(events))
	for _, event := range events {
		if event.CreatedAt.Before(since) {
			continue
		}

		event.CreatedAt = event.CreatedAt.UTC()
		filtered = append(filtered, event)
	}

	sort.Slice(filtered, func(i, j int) bool {
		return filtered[i].CreatedAt.Before(filtered[j].CreatedAt)
	})

	signals := make([]SecuritySignal, 0)
	if signal, ok := recentFailedLoginsSignal(filtered); ok {
		signals = append(signals, signal)
	}

	if signal, ok := successfulLoginAfterFailuresSignal(filtered); ok {
		signals = append(signals, signal)
	}

	if signal, ok := multiplePasswordResetRequestsSignal(filtered); ok {
		signals = append(signals, signal)
	}

	if signal, ok := countEventSignal(
		filtered,
		eventPasswordResetCompleted,
		"recent_password_reset_completed",
		"low",
		10,
		"A password reset was completed recently.",
	); ok {
		signals = append(signals, signal)
	}

	if signal, ok := countEventSignal(
		filtered,
		eventLogoutAll,
		"recent_logout_all",
		"low",
		10,
		"All active sessions were revoked recently.",
	); ok {
		signals = append(signals, signal)
	}

	score := 0
	for _, signal := range signals {
		score += signal.Weight
	}
	if score > 100 {
		score = 100
	}

	return SecuritySummary{
		Score:              score,
		RiskLevel:          riskLevel(score),
		Lookback:           "24h",
		GeneratedAt:        generatedAt,
		AnalyzedEventCount: len(filtered),
		EventsTruncated:    false,
		Signals:            signals,
	}
}

func recentFailedLoginsSignal(events []domain.AuditEvent) (SecuritySignal, bool) {
	maxCount := maxEventsInWindow(events, eventLoginFailed, failedLoginWindow)
	if maxCount < 3 {
		return SecuritySignal{}, false
	}

	return SecuritySignal{
		Code:        "recent_failed_logins",
		Severity:    "medium",
		Weight:      25,
		Description: "Multiple failed login attempts occurred recently.",
		Evidence: map[string]any{
			"count":  maxCount,
			"window": "15m",
		},
	}, true
}

func successfulLoginAfterFailuresSignal(events []domain.AuditEvent) (SecuritySignal, bool) {
	maxCount := 0
	for _, event := range events {
		if event.Type != eventLoginSuccess {
			continue
		}

		windowStart := event.CreatedAt.Add(-failedLoginWindow)
		count := 0
		for _, candidate := range events {
			if candidate.Type != eventLoginFailed {
				continue
			}
			if candidate.CreatedAt.Before(windowStart) || !candidate.CreatedAt.Before(event.CreatedAt) {
				continue
			}

			count++
		}

		if count > maxCount {
			maxCount = count
		}
	}

	if maxCount < 3 {
		return SecuritySignal{}, false
	}

	return SecuritySignal{
		Code:        "successful_login_after_failures",
		Severity:    "high",
		Weight:      40,
		Description: "A successful login occurred after multiple recent failed login attempts.",
		Evidence: map[string]any{
			"failed_attempt_count": maxCount,
			"window":               "15m",
		},
	}, true
}

func multiplePasswordResetRequestsSignal(events []domain.AuditEvent) (SecuritySignal, bool) {
	maxCount := maxEventsInWindow(events, eventPasswordResetRequested, passwordResetRequestWindow)
	if maxCount < 3 {
		return SecuritySignal{}, false
	}

	return SecuritySignal{
		Code:        "multiple_password_reset_requests",
		Severity:    "medium",
		Weight:      30,
		Description: "Multiple password reset requests occurred in a short period.",
		Evidence: map[string]any{
			"count":  maxCount,
			"window": "1h",
		},
	}, true
}

func countEventSignal(events []domain.AuditEvent, eventType string, code string, severity string, weight int, description string) (SecuritySignal, bool) {
	count := 0
	for _, event := range events {
		if event.Type == eventType {
			count++
		}
	}

	if count == 0 {
		return SecuritySignal{}, false
	}

	return SecuritySignal{
		Code:        code,
		Severity:    severity,
		Weight:      weight,
		Description: description,
		Evidence: map[string]any{
			"count": count,
		},
	}, true
}

func maxEventsInWindow(events []domain.AuditEvent, eventType string, window time.Duration) int {
	times := make([]time.Time, 0)
	for _, event := range events {
		if event.Type == eventType {
			times = append(times, event.CreatedAt)
		}
	}

	maxCount := 0
	start := 0
	for end, eventTime := range times {
		for eventTime.Sub(times[start]) > window {
			start++
		}

		count := end - start + 1
		if count > maxCount {
			maxCount = count
		}
	}

	return maxCount
}

func riskLevel(score int) string {
	switch {
	case score < 25:
		return "low"
	case score < 60:
		return "medium"
	default:
		return "high"
	}
}
