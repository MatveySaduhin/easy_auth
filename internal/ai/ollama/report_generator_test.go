package ollama

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MatveySaduhin/easy_auth/internal/service"
)

func TestReportGeneratorValidResponse(t *testing.T) {
	var requestPath string
	var requestBody map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath = r.URL.Path

		if err := json.NewDecoder(r.Body).Decode(&requestBody); err != nil {
			t.Fatalf("decode request: %v", err)
		}

		writeOllamaResponse(t, w, service.SecurityReport{
			Overview:           "Risk is low.",
			Explanation:        "Only low-severity signals were detected.",
			RecommendedActions: []string{"Review recent account activity."},
		})
	}))
	defer server.Close()

	generator := NewReportGenerator(server.URL, "test-model", time.Second)
	report, err := generator.GenerateSecurityReport(context.Background(), testSummary())
	if err != nil {
		t.Fatalf("GenerateSecurityReport() error = %v", err)
	}

	if requestPath != "/api/chat" {
		t.Fatalf("request path = %q, want %q", requestPath, "/api/chat")
	}

	if requestBody["model"] != "test-model" {
		t.Fatalf("model = %v, want %q", requestBody["model"], "test-model")
	}

	if requestBody["stream"] != false {
		t.Fatalf("stream = %v, want false", requestBody["stream"])
	}

	if requestBody["think"] != false {
		t.Fatalf("think = %v, want false", requestBody["think"])
	}

	options, ok := requestBody["options"].(map[string]any)
	if !ok {
		t.Fatalf("options = %#v, want object", requestBody["options"])
	}
	if options["temperature"] != float64(0) {
		t.Fatalf("temperature = %v, want 0", options["temperature"])
	}

	format, ok := requestBody["format"].(map[string]any)
	if !ok {
		t.Fatalf("format = %#v, want JSON schema object", requestBody["format"])
	}
	if format["type"] != "object" {
		t.Fatalf("format type = %v, want object", format["type"])
	}

	payload, err := json.Marshal(requestBody)
	if err != nil {
		t.Fatalf("marshal request body: %v", err)
	}
	for _, forbidden := range []string{
		"user_id",
		"user-1",
		"127.0.0.1",
		"curl/8.18.0",
		"session-1",
		"refresh-token",
		"access-token",
		"token-hash",
	} {
		if strings.Contains(string(payload), forbidden) {
			t.Fatalf("request payload contains forbidden value %q: %s", forbidden, payload)
		}
	}

	if report.Overview != "Risk is low." {
		t.Fatalf("overview = %q, want %q", report.Overview, "Risk is low.")
	}

	if len(report.RecommendedActions) != 1 {
		t.Fatalf("actions len = %d, want %d", len(report.RecommendedActions), 1)
	}
}

func TestReportGeneratorHTTPError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	generator := NewReportGenerator(server.URL, "test-model", time.Second)
	_, err := generator.GenerateSecurityReport(context.Background(), testSummary())
	if err == nil {
		t.Fatal("GenerateSecurityReport() error = nil, want error")
	}
}

func TestReportGeneratorMalformedContent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(ollamaChatResponse{
			Message: ollamaMessage{
				Content: "not-json",
			},
		})
	}))
	defer server.Close()

	generator := NewReportGenerator(server.URL, "test-model", time.Second)
	_, err := generator.GenerateSecurityReport(context.Background(), testSummary())
	if err == nil {
		t.Fatal("GenerateSecurityReport() error = nil, want error")
	}
}

func TestReportGeneratorRejectsUnexpectedReportFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content := `{"overview":"Risk is low.","explanation":"Only low-severity signals were detected.","recommended_actions":[],"score":100}`
		_ = json.NewEncoder(w).Encode(ollamaChatResponse{
			Message: ollamaMessage{
				Content: content,
			},
		})
	}))
	defer server.Close()

	generator := NewReportGenerator(server.URL, "test-model", time.Second)
	_, err := generator.GenerateSecurityReport(context.Background(), testSummary())
	if err == nil {
		t.Fatal("GenerateSecurityReport() error = nil, want error")
	}
}

func TestReportGeneratorRejectsExcessiveOutput(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeOllamaResponse(t, w, service.SecurityReport{
			Overview:           strings.Repeat("a", maxOverviewRunes+1),
			Explanation:        "Explanation.",
			RecommendedActions: []string{"Review recent account activity."},
		})
	}))
	defer server.Close()

	generator := NewReportGenerator(server.URL, "test-model", time.Second)
	_, err := generator.GenerateSecurityReport(context.Background(), testSummary())
	if err == nil {
		t.Fatal("GenerateSecurityReport() error = nil, want error")
	}
}

func TestReportGeneratorRejectsTooManyActions(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeOllamaResponse(t, w, service.SecurityReport{
			Overview:    "Risk is low.",
			Explanation: "Only low-severity signals were detected.",
			RecommendedActions: []string{
				"Action 1.",
				"Action 2.",
				"Action 3.",
				"Action 4.",
				"Action 5.",
				"Action 6.",
			},
		})
	}))
	defer server.Close()

	generator := NewReportGenerator(server.URL, "test-model", time.Second)
	_, err := generator.GenerateSecurityReport(context.Background(), testSummary())
	if err == nil {
		t.Fatal("GenerateSecurityReport() error = nil, want error")
	}
}

func testSummary() service.SecuritySummary {
	return service.SecuritySummary{
		Score:              10,
		RiskLevel:          "low",
		Lookback:           "24h",
		GeneratedAt:        time.Date(2026, 5, 28, 6, 0, 0, 0, time.UTC),
		AnalyzedEventCount: 1,
		EventsTruncated:    false,
		Signals: []service.SecuritySignal{
			{
				Code:        "recent_logout_all",
				Severity:    "low",
				Weight:      10,
				Description: "All active sessions were revoked recently.",
				Evidence: map[string]any{
					"count": 1,
				},
			},
		},
	}
}

func writeOllamaResponse(t *testing.T, w http.ResponseWriter, report service.SecurityReport) {
	t.Helper()

	content, err := json.Marshal(map[string]any{
		"overview":            report.Overview,
		"explanation":         report.Explanation,
		"recommended_actions": report.RecommendedActions,
	})
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}

	err = json.NewEncoder(w).Encode(ollamaChatResponse{
		Message: ollamaMessage{
			Content: string(content),
		},
	})
	if err != nil {
		t.Fatalf("encode response: %v", err)
	}
}

func TestReportGeneratorRejectsMissingRequiredFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content := `{"overview":"Risk is low.","explanation":"Only low-severity signals were detected."}`
		_ = json.NewEncoder(w).Encode(ollamaChatResponse{
			Message: ollamaMessage{
				Content: content,
			},
		})
	}))
	defer server.Close()

	generator := NewReportGenerator(server.URL, "test-model", time.Second)
	_, err := generator.GenerateSecurityReport(context.Background(), testSummary())
	if err == nil {
		t.Fatal("GenerateSecurityReport() error = nil, want error")
	}
}

func TestReportGeneratorRejectsTrailingJSONValue(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content := `{"overview":"Risk is low.","explanation":"Only low-severity signals were detected.","recommended_actions":[]}{"score":100}`
		_ = json.NewEncoder(w).Encode(ollamaChatResponse{
			Message: ollamaMessage{
				Content: content,
			},
		})
	}))
	defer server.Close()

	generator := NewReportGenerator(server.URL, "test-model", time.Second)
	_, err := generator.GenerateSecurityReport(context.Background(), testSummary())
	if err == nil {
		t.Fatal("GenerateSecurityReport() error = nil, want error")
	}
}
