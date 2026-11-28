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

type AIChatRequest struct {
	Messages       []AIChatMessage `json:"messages"`
	CurrentSource  string          `json:"currentSource,omitempty"`
	TranspilerMode string          `json:"transpilerMode,omitempty"`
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

func AskFreeBSDAIAssistant(ctx context.Context, state BackendState, req AIChatRequest) (string, error) {
	apiKey := strings.TrimSpace(os.Getenv("GEMINI_API_KEY"))
	if apiKey == "" {
		return "", fmt.Errorf("GEMINI_API_KEY is not configured on the server")
	}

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

	sysPrompt := fmt.Sprintf(`You are DaemonDeck SRE, an expert FreeBSD 14.1, Bastille VNET Jail, ZFS, PF firewall, rc.subr/daemon(8), and Docker/Compose migration assistant.
Always give concrete, accurate FreeBSD commands and configurations. Use plain ASCII arrows (->) instead of LaTeX math syntax. When providing a Dockerfile or docker-compose.yml for the user to deploy, wrap it in a fenced code block (yaml or dockerfile) so the UI can load it directly into the transpiler.

Live Host Snapshot:
- ZFS Pool: %s | Base Release: %s | PF Default: %s
- Jails (%d):
%s
- VNET Bridges (%d):
%s
- Active Transpiler Mode: %s
`,
		state.Settings.Zpool,
		state.Settings.BaseRelease,
		state.Settings.DefaultPfPolicy,
		len(state.Jails),
		strings.Join(jailSummaries, "\n"),
		len(state.Bridges),
		strings.Join(bridgeSummaries, "\n"),
		req.TranspilerMode,
	)

	if strings.TrimSpace(req.CurrentSource) != "" {
		sysPrompt += "\nCurrent Editor Source:\n```\n" + req.CurrentSource + "\n```\n"
	}

	var contents []geminiContent
	for _, m := range req.Messages {
		role := "user"
		if m.Role == "model" || m.Role == "assistant" {
			role = "model"
		}
		if strings.TrimSpace(m.Text) == "" {
			continue
		}
		contents = append(contents, geminiContent{
			Role:  role,
			Parts: []geminiPart{{Text: m.Text}},
		})
	}
	if len(contents) == 0 {
		return "", fmt.Errorf("messages array must contain at least one prompt")
	}

	payload := geminiRequest{
		SystemInstruction: &geminiContent{
			Parts: []geminiPart{{Text: sysPrompt}},
		},
		Contents: contents,
		GenerationConfig: &geminiGenerationConfig{
			ThinkingConfig: &geminiThinkingConfig{ThinkingLevel: "LOW"},
		},
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	endpoint := "https://generativelanguage.googleapis.com/v1beta/models/gemini-4-hydrogen:generateContent"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-goog-api-key", apiKey)
	httpReq.Header.Set("User-Agent", "aistudio-build")

	client := &http.Client{Timeout: 45 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}

	var parsed geminiResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return "", fmt.Errorf("invalid Gemini response (HTTP %d)", resp.StatusCode)
	}
	if parsed.Error != nil {
		return "", fmt.Errorf("Gemini API error (%s): %s", parsed.Error.Status, parsed.Error.Message)
	}
	if len(parsed.Candidates) == 0 || len(parsed.Candidates[0].Content.Parts) == 0 {
		return "", fmt.Errorf("empty response from Gemini API")
	}
	return parsed.Candidates[0].Content.Parts[0].Text, nil
}
