package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type AIChatMessage struct {
	Role string `json:"role"`
	Text string `json:"text"`
}

type AITranspileSummary struct {
	OK       bool     `json:"ok"`
	Errors   []string `json:"errors"`
	Warnings []string `json:"warnings"`
	Services int      `json:"services"`
	Networks []string `json:"networks"`
}

type AIChatRequest struct {
	Messages         []AIChatMessage     `json:"messages"`
	CurrentSource    string              `json:"currentSource,omitempty"`
	TranspilerMode   string              `json:"transpilerMode,omitempty"`
	Area             string              `json:"area,omitempty"`
	EndpointID       string              `json:"endpointId,omitempty"`
	TranspileSummary *AITranspileSummary `json:"transpileSummary,omitempty"`
}

type AIChatResult struct {
	Reply        string `json:"reply"`
	Model        string `json:"model"`
	EndpointName string `json:"endpointName"`
	Area         string `json:"area"`
}

type geminiThinkingConfig struct {
	ThinkingLevel string `json:"thinkingLevel,omitempty"`
}

type geminiGenerationConfig struct {
	ThinkingConfig *geminiThinkingConfig `json:"thinkingConfig,omitempty"`
}

type geminiRequest struct {
	SystemInstruction *geminiContent          `json:"systemInstruction,omitempty"`
	Contents          []geminiContent         `json:"contents"`
	GenerationConfig  *geminiGenerationConfig `json:"generationConfig,omitempty"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

type geminiPart struct {
	Text string `json:"text"`
}

type geminiResponse struct {
	Candidates []struct {
		Content struct {
			Parts []struct {
				Text string `json:"text"`
			} `json:"parts"`
		} `json:"content"`
	} `json:"candidates"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Status  string `json:"status"`
	} `json:"error,omitempty"`
}

func resolveAIEndpointGo(state BackendState, area, endpointID string) (AiEndpointConfig, string) {
	chosenArea := area
	switch chosenArea {
	case "thinking", "working", "audit", "triage":
	default:
		chosenArea = "working"
	}

	endpoints := state.Settings.AI.Endpoints
	findByID := func(id string) (AiEndpointConfig, bool) {
		for _, ep := range endpoints {
			if ep.ID == id && ep.Enabled {
				return ep, true
			}
		}
		return AiEndpointConfig{}, false
	}

	if endpointID != "" {
		if ep, ok := findByID(endpointID); ok {
			return ep, chosenArea
		}
	}

	var routedID string
	switch chosenArea {
	case "thinking":
		routedID = state.Settings.AI.Routing.Thinking
	case "audit":
		routedID = state.Settings.AI.Routing.Audit
	case "triage":
		routedID = state.Settings.AI.Routing.Triage
	default:
		routedID = state.Settings.AI.Routing.Working
	}
	if routedID != "" {
		if ep, ok := findByID(routedID); ok {
			return ep, chosenArea
		}
	}

	for _, ep := range endpoints {
		if ep.Enabled {
			return ep, chosenArea
		}
	}

	return AiEndpointConfig{
		ID:            "ai-default-gemini",
		Name:          "Gemini Default",
		Provider:      "gemini",
		Model:         "gemini-4-hydrogen",
		BaseURL:       "https://generativelanguage.googleapis.com",
		APIKeyEnvVar:  "GEMINI_API_KEY",
		ThinkingLevel: "LOW",
		Enabled:       true,
	}, chosenArea
}

func AskFreeBSDAIAssistant(ctx context.Context, state BackendState, req AIChatRequest) (AIChatResult, error) {
	ep, area := resolveAIEndpointGo(state, req.Area, req.EndpointID)

	var jailSummaries []string
	for _, j := range state.Jails {
		ip := "none"
		br := "none"
		if len(j.Vnet) > 0 {
			ip = j.Vnet[0].IP
			br = j.Vnet[0].Bridge
		}
		jailSummaries = append(jailSummaries, fmt.Sprintf("- #%d %s (%s, %s, %s/%s, rc.d=%s)", j.JID, j.Name, j.State, j.OriginImage, br, ip, j.RcServiceName))
	}

	var bridgeSummaries []string
	for _, b := range state.Bridges {
		bridgeSummaries = append(bridgeSummaries, fmt.Sprintf("- %s (%s, %s, internalOnly=%v)", b.BridgeIface, b.Name, b.Subnet, b.InternalOnly))
	}

	sysPrompt := fmt.Sprintf(`You are DaemonDeck SRE (area=%s), an expert FreeBSD 14.1, Bastille VNET Jail, ZFS, PF firewall, rc.subr/daemon(8), and Docker/Compose/docker-file.yaml migration assistant.
Always give concrete, accurate FreeBSD commands and configurations. Use plain ASCII arrows (->) instead of LaTeX math syntax. When providing a Dockerfile, docker-file.yaml, or docker-compose.yml for the user to deploy, wrap it in a fenced code block (yaml or dockerfile) so the UI can load it directly into the transpiler.

Live Host Snapshot:
- ZFS Pool: %s | Base Release: %s | PF Default: %s | Proxy Engine: %s
- Jails (%d):
%s
- VNET Bridges (%d):
%s
- Active Transpiler Mode: %s
`,
		area,
		state.Settings.Zpool,
		state.Settings.BaseRelease,
		state.Settings.DefaultPfPolicy,
		state.Settings.ActiveProxyEngine,
		len(state.Jails),
		strings.Join(jailSummaries, "\n"),
		len(state.Bridges),
		strings.Join(bridgeSummaries, "\n"),
		req.TranspilerMode,
	)

	if req.TranspileSummary != nil {
		sysPrompt += fmt.Sprintf("\nTranspile Summary: ok=%v, services=%d, networks=%s, errors=%d, warnings=%d\n",
			req.TranspileSummary.OK,
			req.TranspileSummary.Services,
			strings.Join(req.TranspileSummary.Networks, ", "),
			len(req.TranspileSummary.Errors),
			len(req.TranspileSummary.Warnings),
		)
	}

	if strings.TrimSpace(req.CurrentSource) != "" {
		sysPrompt += "\nCurrent Editor Source:\n```\n" + req.CurrentSource + "\n```\n"
	}

	var cleanMsgs []AIChatMessage
	for _, m := range req.Messages {
		if strings.TrimSpace(m.Text) == "" {
			continue
		}
		cleanMsgs = append(cleanMsgs, m)
	}
	if len(cleanMsgs) == 0 {
		return AIChatResult{}, fmt.Errorf("messages array must contain at least one prompt")
	}

	apiKey := ""
	if strings.TrimSpace(ep.APIKeyEnvVar) != "" {
		apiKey = strings.TrimSpace(os.Getenv(ep.APIKeyEnvVar))
	}
	if apiKey == "" && ep.Provider == "gemini" {
		apiKey = strings.TrimSpace(os.Getenv("GEMINI_API_KEY"))
	}

	client := &http.Client{Timeout: 45 * time.Second}

	switch ep.Provider {
	case "anthropic":
		if apiKey == "" {
			return AIChatResult{}, fmt.Errorf("%s is not configured on the server", ep.APIKeyEnvVar)
		}
		msgs := make([]map[string]string, 0, len(cleanMsgs))
		for _, m := range cleanMsgs {
			role := "user"
			if m.Role == "model" || m.Role == "assistant" {
				role = "assistant"
			}
			msgs = append(msgs, map[string]string{"role": role, "content": m.Text})
		}
		body, _ := json.Marshal(map[string]any{
			"model":      ep.Model,
			"max_tokens": 2048,
			"system":     sysPrompt,
			"messages":   msgs,
		})
		base := strings.TrimRight(ep.BaseURL, "/")
		if base == "" {
			base = "https://api.anthropic.com"
		}
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/messages", bytes.NewReader(body))
		if err != nil {
			return AIChatResult{}, err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("x-api-key", apiKey)
		httpReq.Header.Set("anthropic-version", "2023-06-01")
		resp, err := client.Do(httpReq)
		if err != nil {
			return AIChatResult{}, err
		}
		defer resp.Body.Close()
		respBytes, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 400 {
			return AIChatResult{}, fmt.Errorf("Anthropic API HTTP %d: %s", resp.StatusCode, sanitizeSingleLineGo(string(respBytes), 220))
		}
		var parsed struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		}
		if err := json.Unmarshal(respBytes, &parsed); err != nil || len(parsed.Content) == 0 {
			return AIChatResult{}, fmt.Errorf("empty response from Anthropic API")
		}
		return AIChatResult{Reply: parsed.Content[0].Text, Model: ep.Model, EndpointName: ep.Name, Area: area}, nil

	case "openai-compatible", "kiro", "openrouter", "ollama":
		if ep.Provider != "ollama" && apiKey == "" {
			return AIChatResult{}, fmt.Errorf("%s is not configured on the server", ep.APIKeyEnvVar)
		}
		msgs := make([]map[string]string, 0, len(cleanMsgs)+1)
		msgs = append(msgs, map[string]string{"role": "system", "content": sysPrompt})
		for _, m := range cleanMsgs {
			role := "user"
			if m.Role == "model" || m.Role == "assistant" {
				role = "assistant"
			}
			msgs = append(msgs, map[string]string{"role": role, "content": m.Text})
		}
		body, _ := json.Marshal(map[string]any{
			"model":    ep.Model,
			"messages": msgs,
		})
		base := strings.TrimRight(ep.BaseURL, "/")
		if base == "" {
			base = "https://api.openai.com/v1"
		}
		url := base + "/chat/completions"
		if strings.HasSuffix(base, "/chat/completions") {
			url = base
		}
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return AIChatResult{}, err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		if apiKey != "" {
			httpReq.Header.Set("Authorization", "Bearer "+apiKey)
		}
		resp, err := client.Do(httpReq)
		if err != nil {
			return AIChatResult{}, err
		}
		defer resp.Body.Close()
		respBytes, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 400 {
			return AIChatResult{}, fmt.Errorf("%s API HTTP %d: %s", ep.Name, resp.StatusCode, sanitizeSingleLineGo(string(respBytes), 220))
		}
		var parsed struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(respBytes, &parsed); err != nil || len(parsed.Choices) == 0 {
			return AIChatResult{}, fmt.Errorf("empty response from %s", ep.Name)
		}
		return AIChatResult{Reply: parsed.Choices[0].Message.Content, Model: ep.Model, EndpointName: ep.Name, Area: area}, nil

	default:
		if apiKey == "" {
			return AIChatResult{}, fmt.Errorf("GEMINI_API_KEY is not configured on the server")
		}
		var contents []geminiContent
		for _, m := range cleanMsgs {
			role := "user"
			if m.Role == "model" || m.Role == "assistant" {
				role = "model"
			}
			contents = append(contents, geminiContent{
				Role:  role,
				Parts: []geminiPart{{Text: m.Text}},
			})
		}
		thinkLevel := strings.ToUpper(strings.TrimSpace(ep.ThinkingLevel))
		var genCfg *geminiGenerationConfig
		if thinkLevel != "" && thinkLevel != "OFF" {
			genCfg = &geminiGenerationConfig{
				ThinkingConfig: &geminiThinkingConfig{ThinkingLevel: thinkLevel},
			}
		}
		payload := geminiRequest{
			SystemInstruction: &geminiContent{Parts: []geminiPart{{Text: sysPrompt}}},
			Contents:          contents,
			GenerationConfig:  genCfg,
		}
		bodyBytes, err := json.Marshal(payload)
		if err != nil {
			return AIChatResult{}, err
		}
		model := ep.Model
		if model == "" {
			model = "gemini-4-hydrogen"
		}
		base := strings.TrimRight(ep.BaseURL, "/")
		if base == "" {
			base = "https://generativelanguage.googleapis.com"
		}
		endpoint := fmt.Sprintf("%s/v1beta/models/%s:generateContent", base, model)
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
		if err != nil {
			return AIChatResult{}, err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("x-goog-api-key", apiKey)
		httpReq.Header.Set("User-Agent", "aistudio-build")

		resp, err := client.Do(httpReq)
		if err != nil {
			return AIChatResult{}, err
		}
		defer resp.Body.Close()

		respBytes, err := io.ReadAll(resp.Body)
		if err != nil {
			return AIChatResult{}, err
		}
		var parsed geminiResponse
		if err := json.Unmarshal(respBytes, &parsed); err != nil {
			return AIChatResult{}, fmt.Errorf("invalid Gemini response (HTTP %d)", resp.StatusCode)
		}
		if parsed.Error != nil {
			return AIChatResult{}, fmt.Errorf("Gemini API error (%s): %s", parsed.Error.Status, parsed.Error.Message)
		}
		if len(parsed.Candidates) == 0 || len(parsed.Candidates[0].Content.Parts) == 0 {
			return AIChatResult{}, fmt.Errorf("empty response from Gemini API")
		}
		return AIChatResult{
			Reply:        parsed.Candidates[0].Content.Parts[0].Text,
			Model:        model,
			EndpointName: ep.Name,
			Area:         area,
		}, nil
	}
}
