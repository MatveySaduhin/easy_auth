package ollama

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/MatveySaduhin/easy_auth/internal/service"
)

const (
	maxOverviewRunes    = 500
	maxExplanationRunes = 1500
	maxActionRunes      = 300
	maxActions          = 5
)

type ReportGenerator struct {
	baseURL string
	model   string
	client  *http.Client
}

func NewReportGenerator(baseURL string, model string, timeout time.Duration) *ReportGenerator {
	return &ReportGenerator{
		baseURL: strings.TrimRight(baseURL, "/"),
		model:   model,
		client: &http.Client{
			Timeout: timeout,
		},
	}
}

func (g *ReportGenerator) GenerateSecurityReport(ctx context.Context, summary service.SecuritySummary) (service.SecurityReport, error) {
	summaryJSON, err := json.Marshal(toPromptSummary(summary))
	if err != nil {
		return service.SecurityReport{}, fmt.Errorf("marshal security summary prompt: %w", err)
	}

	requestBody, err := json.Marshal(ollamaChatRequest{
		Model:  g.model,
		Stream: false,
		Think:  false,
		Options: ollamaOptions{
			Temperature: 0,
		},
		Format: reportJSONSchema(),
		Messages: []ollamaMessage{
			{
				Role: "system",

				Content: "You are an explanatory security reporting assistant. The deterministic summary is authoritative. Do not calculate, modify, reinterpret, or restate signal weights incorrectly. You may mention the provided overall risk level and score only as already-calculated values. Describe only evidence present in the supplied signals. Do not invent events, causes, compromised credentials, sensitive-data access, or actions already performed. Use cautious language such as 'may indicate' when discussing possible abuse. Produce only the requested JSON report.",
			},
			{
				Role:    "user",
				Content: string(summaryJSON),
			},
		},
	})
	if err != nil {
		return service.SecurityReport{}, fmt.Errorf("marshal ollama chat request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.baseURL+"/api/chat", bytes.NewReader(requestBody))
	if err != nil {
		return service.SecurityReport{}, fmt.Errorf("create ollama chat request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := g.client.Do(req)
	if err != nil {
		return service.SecurityReport{}, fmt.Errorf("call ollama chat: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return service.SecurityReport{}, fmt.Errorf("ollama chat returned status %d", resp.StatusCode)
	}

	var chatResponse ollamaChatResponse
	if err := json.NewDecoder(resp.Body).Decode(&chatResponse); err != nil {
		return service.SecurityReport{}, fmt.Errorf("decode ollama chat response: %w", err)
	}

	var content reportContent
	decoder := json.NewDecoder(strings.NewReader(chatResponse.Message.Content))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&content); err != nil {
		return service.SecurityReport{}, fmt.Errorf("decode ollama report content: %w", err)
	}

	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return service.SecurityReport{}, fmt.Errorf("decode ollama report content: unexpected trailing JSON value")
		}

		return service.SecurityReport{}, fmt.Errorf("decode ollama report content trailing data: %w", err)
	}

	if content.Overview == nil ||
		content.Explanation == nil ||
		content.RecommendedActions == nil {
		return service.SecurityReport{}, fmt.Errorf("ollama report is missing required fields")
	}

	report := service.SecurityReport{
		Overview:           *content.Overview,
		Explanation:        *content.Explanation,
		RecommendedActions: *content.RecommendedActions,
	}
	if err := validateReport(report); err != nil {
		return service.SecurityReport{}, err
	}

	if report.RecommendedActions == nil {
		report.RecommendedActions = []string{}
	}

	return report, nil
}

type ollamaChatRequest struct {
	Model    string          `json:"model"`
	Stream   bool            `json:"stream"`
	Think    bool            `json:"think"`
	Options  ollamaOptions   `json:"options"`
	Format   map[string]any  `json:"format"`
	Messages []ollamaMessage `json:"messages"`
}

type ollamaOptions struct {
	Temperature int `json:"temperature"`
}

type ollamaMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type ollamaChatResponse struct {
	Message ollamaMessage `json:"message"`
}

type reportContent struct {
	Overview           *string   `json:"overview"`
	Explanation        *string   `json:"explanation"`
	RecommendedActions *[]string `json:"recommended_actions"`
}

type promptSummary struct {
	Score              int            `json:"score"`
	RiskLevel          string         `json:"risk_level"`
	Lookback           string         `json:"lookback"`
	GeneratedAt        time.Time      `json:"generated_at"`
	AnalyzedEventCount int            `json:"analyzed_event_count"`
	EventsTruncated    bool           `json:"events_truncated"`
	Signals            []promptSignal `json:"signals"`
}

type promptSignal struct {
	Code        string         `json:"code"`
	Severity    string         `json:"severity"`
	Weight      int            `json:"weight"`
	Description string         `json:"description"`
	Evidence    map[string]any `json:"evidence"`
}

func toPromptSummary(summary service.SecuritySummary) promptSummary {
	signals := make([]promptSignal, 0, len(summary.Signals))
	for _, signal := range summary.Signals {
		signals = append(signals, promptSignal{
			Code:        signal.Code,
			Severity:    signal.Severity,
			Weight:      signal.Weight,
			Description: signal.Description,
			Evidence:    signal.Evidence,
		})
	}

	return promptSummary{
		Score:              summary.Score,
		RiskLevel:          summary.RiskLevel,
		Lookback:           summary.Lookback,
		GeneratedAt:        summary.GeneratedAt.UTC(),
		AnalyzedEventCount: summary.AnalyzedEventCount,
		EventsTruncated:    summary.EventsTruncated,
		Signals:            signals,
	}
}

func reportJSONSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"overview", "explanation", "recommended_actions"},
		"properties": map[string]any{
			"overview": map[string]any{
				"type": "string",
			},
			"explanation": map[string]any{
				"type": "string",
			},
			"recommended_actions": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type": "string",
				},
			},
		},
	}
}

func validateReport(report service.SecurityReport) error {
	if strings.TrimSpace(report.Overview) == "" {
		return fmt.Errorf("ollama report overview is empty")
	}

	if strings.TrimSpace(report.Explanation) == "" {
		return fmt.Errorf("ollama report explanation is empty")
	}

	if utf8.RuneCountInString(report.Overview) > maxOverviewRunes {
		return fmt.Errorf("ollama report overview exceeds %d characters", maxOverviewRunes)
	}

	if utf8.RuneCountInString(report.Explanation) > maxExplanationRunes {
		return fmt.Errorf("ollama report explanation exceeds %d characters", maxExplanationRunes)
	}

	if len(report.RecommendedActions) > maxActions {
		return fmt.Errorf("ollama report has more than %d recommended actions", maxActions)
	}

	for _, action := range report.RecommendedActions {
		if strings.TrimSpace(action) == "" {
			return fmt.Errorf("ollama report contains an empty recommended action")
		}

		if utf8.RuneCountInString(action) > maxActionRunes {
			return fmt.Errorf("ollama report recommended action exceeds %d characters", maxActionRunes)
		}
	}

	return nil
}
