package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAIAdviseOpenAIAndGeminiMock(t *testing.T) {
	origOpenAI, origGemini := openAIURL, geminiBase
	defer func() { openAIURL, geminiBase = origOpenAI, origGemini }()

	oSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-test" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"invalid key"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"Desative SMBv1 via PowerShell."}}]}`))
	}))
	defer oSrv.Close()
	openAIURL = oSrv.URL

	gSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.RawQuery, "key=gm-test") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"message":"bad key"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"Restrinja a porta 3389 com NLA."}]}}]}`))
	}))
	defer gSrv.Close()
	geminiBase = gSrv.URL

	app := &App{dir: t.TempDir(), oui: newOUI("")}

	call := func(method string, body map[string]any) map[string]any {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, "/api?action=ai_advise", bytes.NewReader(b))
		w := httptest.NewRecorder()
		app.api(w, req)
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("invalid json: %v (%s)", err, w.Body.String())
		}
		return out
	}

	if r := call(http.MethodGet, nil); r["error"] == nil {
		t.Fatalf("expected GET rejection")
	}
	if r := call(http.MethodPost, map[string]any{"provider": "openai", "api_key": ""}); r["error"] == nil {
		t.Fatalf("expected empty api_key error")
	}
	if r := call(http.MethodPost, map[string]any{"provider": "openai", "api_key": "sk-test", "porta": 445, "service": "SMB"}); r["content"] != "Desative SMBv1 via PowerShell." {
		t.Fatalf("unexpected openai response: %+v", r)
	}
	if r := call(http.MethodPost, map[string]any{"provider": "openai", "api_key": "bad", "porta": 445}); !strings.Contains(r["error"].(string), "401") {
		t.Fatalf("expected 401 error, got %+v", r)
	}
	if r := call(http.MethodPost, map[string]any{"provider": "gemini", "api_key": "gm-test", "porta": 3389, "service": "RDP"}); r["content"] != "Restrinja a porta 3389 com NLA." {
		t.Fatalf("unexpected gemini response: %+v", r)
	}
}
