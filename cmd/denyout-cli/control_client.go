package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nareyko/denyout/internal/desktop"
)

// controlToken authenticates proxyd to the tray's control server.
var controlToken string

// readControlToken takes the token from the first line of stdin when the tray says it
// sends one.
func readControlToken(getenv func(string) string, stdin io.Reader) string {
	if getenv(desktop.EnvControlStdin) != "1" {
		return ""
	}
	line, _ := bufio.NewReader(io.LimitReader(stdin, 256)).ReadString('\n')
	return strings.TrimSpace(line)
}

// controlDo sends one authenticated request to the tray.
func controlDo(timeout time.Duration, method, u string, body []byte) (*http.Response, error) {
	req, err := http.NewRequest(method, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if controlToken != "" {
		req.Header.Set("Authorization", "Bearer "+controlToken)
	}
	client := &http.Client{Timeout: timeout}
	return client.Do(req)
}

func askViaControl(base, host string) string {
	u := strings.TrimRight(base, "/") + "/ask?host=" + url.QueryEscape(host)
	resp, err := controlDo(5*time.Minute, http.MethodGet, u, nil)
	if err != nil {
		return "deny"
	}
	defer resp.Body.Close()
	var out struct {
		Action string `json:"action"`
	}
	if json.NewDecoder(resp.Body).Decode(&out) != nil {
		return "deny"
	}
	switch out.Action {
	case "once", "always", "deny":
		return out.Action
	default:
		return "deny"
	}
}

func postControlAlways(base, host string) {
	u := strings.TrimRight(base, "/") + "/always"
	body, _ := json.Marshal(map[string]string{"host": host})
	resp, err := controlDo(10*time.Second, http.MethodPost, u, body)
	if err == nil {
		resp.Body.Close()
	}
}

func postControlDenyEvent(base, host string, reasons []string, redactedURL string, doNotify bool) {
	u := strings.TrimRight(base, "/") + "/deny-event"
	body, _ := json.Marshal(map[string]any{
		"host":    host,
		"reasons": reasons,
		"url":     redactedURL,
		"notify":  doNotify,
	})
	resp, err := controlDo(5*time.Second, http.MethodPost, u, body)
	if err == nil {
		resp.Body.Close()
	}
}
