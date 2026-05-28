package service

import (
	"testing"
	"time"

	"github.com/MatveySaduhin/easy_auth/internal/domain"
)

func TestAnalyzeSecuritySummaryNoEvents(t *testing.T) {
	now := fixedSummaryNow()

	summary := AnalyzeSecuritySummary(nil, now)

	if summary.Score != 0 {
		t.Fatalf("score = %d, want %d", summary.Score, 0)
	}
	if summary.RiskLevel != "low" {
		t.Fatalf("risk level = %q, want %q", summary.RiskLevel, "low")
	}
	if len(summary.Signals) != 0 {
		t.Fatalf("signals len = %d, want %d", len(summary.Signals), 0)
	}
}

func TestAnalyzeSecuritySummaryRecentFailedLogins(t *testing.T) {
	now := fixedSummaryNow()

	summary := AnalyzeSecuritySummary([]domain.AuditEvent{
		summaryEvent(eventLoginFailed, now.Add(-14*time.Minute)),
		summaryEvent(eventLoginFailed, now.Add(-10*time.Minute)),
		summaryEvent(eventLoginFailed, now.Add(-time.Minute)),
	}, now)

	assertSummarySignal(t, summary, "recent_failed_logins", 25, "medium")
	if summary.Score != 25 {
		t.Fatalf("score = %d, want %d", summary.Score, 25)
	}
	if summary.RiskLevel != "medium" {
		t.Fatalf("risk level = %q, want %q", summary.RiskLevel, "medium")
	}
}

func TestAnalyzeSecuritySummaryFewerThanThreeFailedLogins(t *testing.T) {
	now := fixedSummaryNow()

	summary := AnalyzeSecuritySummary([]domain.AuditEvent{
		summaryEvent(eventLoginFailed, now.Add(-10*time.Minute)),
		summaryEvent(eventLoginFailed, now.Add(-time.Minute)),
	}, now)

	assertNoSummarySignal(t, summary, "recent_failed_logins")
}

func TestAnalyzeSecuritySummaryFailedLoginsOutsideWindow(t *testing.T) {
	now := fixedSummaryNow()

	summary := AnalyzeSecuritySummary([]domain.AuditEvent{
		summaryEvent(eventLoginFailed, now.Add(-31*time.Minute)),
		summaryEvent(eventLoginFailed, now.Add(-16*time.Minute)),
		summaryEvent(eventLoginFailed, now.Add(-time.Minute)),
	}, now)

	assertNoSummarySignal(t, summary, "recent_failed_logins")
}

func TestAnalyzeSecuritySummarySuccessfulLoginAfterFailures(t *testing.T) {
	now := fixedSummaryNow()

	summary := AnalyzeSecuritySummary([]domain.AuditEvent{
		summaryEvent(eventLoginSuccess, now.Add(-time.Minute)),
		summaryEvent(eventLoginFailed, now.Add(-14*time.Minute)),
		summaryEvent(eventLoginFailed, now.Add(-10*time.Minute)),
		summaryEvent(eventLoginFailed, now.Add(-2*time.Minute)),
	}, now)

	assertSummarySignal(t, summary, "successful_login_after_failures", 40, "high")
}

func TestAnalyzeSecuritySummaryLoginSuccessBeforeFailuresDoesNotTrigger(t *testing.T) {
	now := fixedSummaryNow()

	summary := AnalyzeSecuritySummary([]domain.AuditEvent{
		summaryEvent(eventLoginSuccess, now.Add(-14*time.Minute)),
		summaryEvent(eventLoginFailed, now.Add(-10*time.Minute)),
		summaryEvent(eventLoginFailed, now.Add(-5*time.Minute)),
		summaryEvent(eventLoginFailed, now.Add(-time.Minute)),
	}, now)

	assertNoSummarySignal(t, summary, "successful_login_after_failures")
}

func TestAnalyzeSecuritySummaryMultiplePasswordResetRequests(t *testing.T) {
	now := fixedSummaryNow()

	summary := AnalyzeSecuritySummary([]domain.AuditEvent{
		summaryEvent(eventPasswordResetRequested, now.Add(-50*time.Minute)),
		summaryEvent(eventPasswordResetRequested, now.Add(-25*time.Minute)),
		summaryEvent(eventPasswordResetRequested, now.Add(-time.Minute)),
	}, now)

	assertSummarySignal(t, summary, "multiple_password_reset_requests", 30, "medium")
}

func TestAnalyzeSecuritySummaryPasswordResetCompleted(t *testing.T) {
	now := fixedSummaryNow()

	summary := AnalyzeSecuritySummary([]domain.AuditEvent{
		summaryEvent(eventPasswordResetCompleted, now.Add(-time.Minute)),
	}, now)

	assertSummarySignal(t, summary, "recent_password_reset_completed", 10, "low")
}

func TestAnalyzeSecuritySummaryLogoutAll(t *testing.T) {
	now := fixedSummaryNow()

	summary := AnalyzeSecuritySummary([]domain.AuditEvent{
		summaryEvent(eventLogoutAll, now.Add(-time.Minute)),
	}, now)

	assertSummarySignal(t, summary, "recent_logout_all", 10, "low")
}

func TestAnalyzeSecuritySummaryCombinedSignalsCapScoreAt100(t *testing.T) {
	now := fixedSummaryNow()

	summary := AnalyzeSecuritySummary([]domain.AuditEvent{
		summaryEvent(eventLoginSuccess, now.Add(-time.Minute)),
		summaryEvent(eventLoginFailed, now.Add(-14*time.Minute)),
		summaryEvent(eventLoginFailed, now.Add(-10*time.Minute)),
		summaryEvent(eventLoginFailed, now.Add(-2*time.Minute)),
		summaryEvent(eventPasswordResetRequested, now.Add(-50*time.Minute)),
		summaryEvent(eventPasswordResetRequested, now.Add(-25*time.Minute)),
		summaryEvent(eventPasswordResetRequested, now.Add(-time.Minute)),
		summaryEvent(eventPasswordResetCompleted, now.Add(-time.Minute)),
		summaryEvent(eventLogoutAll, now.Add(-time.Minute)),
	}, now)

	if summary.Score != 100 {
		t.Fatalf("score = %d, want capped score %d", summary.Score, 100)
	}
	if summary.RiskLevel != "high" {
		t.Fatalf("risk level = %q, want %q", summary.RiskLevel, "high")
	}
}

func TestAnalyzeSecuritySummaryIgnoresEventsOutsideLookback(t *testing.T) {
	now := fixedSummaryNow()

	summary := AnalyzeSecuritySummary([]domain.AuditEvent{
		summaryEvent(eventLoginFailed, now.Add(-25*time.Hour)),
		summaryEvent(eventLoginFailed, now.Add(-25*time.Hour-time.Minute)),
		summaryEvent(eventLoginFailed, now.Add(-25*time.Hour-2*time.Minute)),
	}, now)

	if summary.AnalyzedEventCount != 0 {
		t.Fatalf("analyzed event count = %d, want %d", summary.AnalyzedEventCount, 0)
	}
	assertNoSummarySignal(t, summary, "recent_failed_logins")
}

func fixedSummaryNow() time.Time {
	return time.Date(2026, 5, 28, 6, 0, 0, 0, time.UTC)
}

func summaryEvent(eventType string, createdAt time.Time) domain.AuditEvent {
	return domain.AuditEvent{
		Type:      eventType,
		Metadata:  map[string]any{},
		CreatedAt: createdAt,
	}
}

func assertSummarySignal(t *testing.T, summary SecuritySummary, code string, weight int, severity string) {
	t.Helper()

	for _, signal := range summary.Signals {
		if signal.Code != code {
			continue
		}

		if signal.Weight != weight {
			t.Fatalf("signal %q weight = %d, want %d", code, signal.Weight, weight)
		}
		if signal.Severity != severity {
			t.Fatalf("signal %q severity = %q, want %q", code, signal.Severity, severity)
		}

		return
	}

	t.Fatalf("signal %q was not found in %#v", code, summary.Signals)
}

func assertNoSummarySignal(t *testing.T, summary SecuritySummary, code string) {
	t.Helper()

	for _, signal := range summary.Signals {
		if signal.Code == code {
			t.Fatalf("signal %q was found unexpectedly", code)
		}
	}
}
