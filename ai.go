package main

// Consultoria de segurança real via API OpenAI (ChatGPT) ou Google Gemini.
// Nenhuma resposta é simulada: se a chave for inválida ou não houver internet,
// devolve o erro real retornado pelo provedor.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

var (
	aiHTTPClient = &http.Client{Timeout: 25 * time.Second}
	openAIURL    = "https://api.openai.com/v1/chat/completions"
	geminiBase   = "https://generativelanguage.googleapis.com/v1beta/models"
)

type aiAdviseReq struct {
	Provider string `json:"provider"`
	APIKey   string `json:"api_key"`
	CVE      string `json:"cve"`
	Porta    int    `json:"porta"`
	Service  string `json:"service"`
	Banner   string `json:"banner"`
	OS       string `json:"os"`
	IP       string `json:"ip"`
}

func buildAIPrompt(in aiAdviseReq) string {
	var sb strings.Builder
	sb.WriteString("Você é um engenheiro de segurança de redes. Responda em português do Brasil de forma objetiva e prática.\n")
	sb.WriteString("Analise o seguinte achado de varredura de rede local e forneça:\n")
	sb.WriteString("1) Risco real e o que validar (diferencie exposição de vulnerabilidade confirmada).\n")
	sb.WriteString("2) Passos diretos de mitigação (incluindo comandos PowerShell/Windows ou Linux quando aplicável).\n")
	sb.WriteString("Dados do host:\n")
	if in.IP != "" {
		fmt.Fprintf(&sb, "- IP: %s\n", in.IP)
	}
	if in.OS != "" {
		fmt.Fprintf(&sb, "- Sistema Operacional estimado: %s\n", in.OS)
	}
	fmt.Fprintf(&sb, "- Porta: %d\n", in.Porta)
	if in.Service != "" {
		fmt.Fprintf(&sb, "- Serviço: %s\n", in.Service)
	}
	if in.CVE != "" {
		fmt.Fprintf(&sb, "- Código/Referência: %s\n", in.CVE)
	}
	if in.Banner != "" {
		fmt.Fprintf(&sb, "- Banner capturado: %s\n", in.Banner)
	}
	return sb.String()
}

func callOpenAI(ctx context.Context, apiKey, prompt string) (string, error) {
	payload := map[string]any{
		"model": "gpt-4o-mini",
		"messages": []map[string]string{
			{"role": "system", "content": "Você é um especialista sênior em cibersegurança defensiva."},
			{"role": "user", "content": prompt},
		},
		"temperature": 0.3,
		"max_tokens":  650,
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, openAIURL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)

	resp, err := aiHTTPClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("Falha ao conectar à OpenAI: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", formatAIHTTPError("OpenAI", resp.StatusCode, raw)
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		return "", fmt.Errorf("Resposta inesperada da OpenAI.")
	}
	return strings.TrimSpace(out.Choices[0].Message.Content), nil
}

func callGemini(ctx context.Context, apiKey, prompt string) (string, error) {
	models := []string{"gemini-2.5-flash", "gemini-2.0-flash"}
	payload := map[string]any{
		"contents": []map[string]any{
			{"parts": []map[string]string{{"text": prompt}}},
		},
		"generationConfig": map[string]any{
			"temperature":     0.3,
			"maxOutputTokens": 700,
		},
	}
	body, _ := json.Marshal(payload)
	var lastErr error
	for _, model := range models {
		url := fmt.Sprintf("%s/%s:generateContent?key=%s", strings.TrimRight(geminiBase, "/"), model, apiKey)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := aiHTTPClient.Do(req)
		if err != nil {
			return "", fmt.Errorf("Falha ao conectar ao Gemini: %w", err)
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			lastErr = formatAIHTTPError("Gemini", resp.StatusCode, raw)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return "", formatAIHTTPError("Gemini", resp.StatusCode, raw)
		}
		var out struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
		}
		if err := json.Unmarshal(raw, &out); err != nil || len(out.Candidates) == 0 || len(out.Candidates[0].Content.Parts) == 0 {
			return "", fmt.Errorf("Resposta inesperada do Gemini.")
		}
		var texts []string
		for _, p := range out.Candidates[0].Content.Parts {
			if p.Text != "" {
				texts = append(texts, p.Text)
			}
		}
		return strings.TrimSpace(strings.Join(texts, "\n")), nil
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", fmt.Errorf("Nenhum modelo Gemini disponível.")
}

func formatAIHTTPError(provider string, status int, raw []byte) error {
	var e struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	msg := ""
	if json.Unmarshal(raw, &e) == nil && e.Error.Message != "" {
		msg = e.Error.Message
	}
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		if msg == "" {
			msg = "verifique sua chave de API"
		}
		return fmt.Errorf("%s recusou a chave (HTTP %d): %s", provider, status, msg)
	case http.StatusTooManyRequests:
		if msg == "" {
			msg = "limite de requisições excedido"
		}
		return fmt.Errorf("%s: limite excedido (HTTP 429): %s", provider, msg)
	default:
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
			if len(msg) > 200 {
				msg = msg[:200]
			}
		}
		return fmt.Errorf("Erro na API %s (HTTP %d): %s", provider, status, msg)
	}
}

func (a *App) handleAIAdvise(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, "Use POST.")
		return
	}
	var in aiAdviseReq
	if err := jsonDecode(r, &in); err != nil {
		writeErr(w, "Dados inválidos: "+err.Error())
		return
	}
	in.APIKey = strings.TrimSpace(in.APIKey)
	in.Provider = strings.ToLower(strings.TrimSpace(in.Provider))
	if in.APIKey == "" {
		writeErr(w, "Configure sua chave de API em ⚙️ Config antes de consultar a IA.")
		return
	}
	if in.Provider == "" {
		in.Provider = "openai"
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	prompt := buildAIPrompt(in)

	var (
		text string
		err  error
	)
	switch in.Provider {
	case "openai":
		text, err = callOpenAI(ctx, in.APIKey, prompt)
	case "gemini":
		text, err = callGemini(ctx, in.APIKey, prompt)
	default:
		writeErr(w, "Provedor de IA desconhecido: "+in.Provider)
		return
	}
	if err != nil {
		writeErr(w, err.Error())
		return
	}
	writeJSON(w, map[string]any{
		"success":  true,
		"provider": in.Provider,
		"content":  text,
	})
}
