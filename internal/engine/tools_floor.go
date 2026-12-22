package engine

import (
	"strings"
	"unicode"
)

// Deterministic floor under the LLM tier for MCP and browser tool calls.
//
// The classifier prompt tells the LLM that a call which sends, creates,
// updates or deletes is never safe, but the model that answers is small and
// cheap, and in a live check it allowed `update_agent` with a changed monthly
// ceiling. Like the Bash path, where tier 1 and tier 2 are deterministic and
// the LLM only gets what they leave open, a tool whose name says it changes
// something never reaches the LLM: it goes to the normal permission prompt.
//
// DEFENCE IN DEPTH: this floor, the "never safe" rule in the classifier
// prompt (internal/llm/classifier.md) and the LLM's approve-only role each
// stand alone. A false positive costs one prompt; a false negative costs an
// unreviewed write. When in doubt, a name is floored.

// mcpWriteTokens are name tokens (split on _ - and camelCase, lowercased)
// that mark a tool as changing state, spending money or sending data out.
var mcpWriteTokens = map[string]bool{
	"create": true, "update": true, "delete": true, "remove": true, "destroy": true,
	"purge": true, "send": true, "post": true, "publish": true, "deploy": true,
	"share": true, "approve": true, "reject": true, "grant": true, "revoke": true,
	"invite": true, "add": true, "edit": true, "write": true, "set": true,
	"upload": true, "import": true, "move": true, "copy": true, "trash": true,
	"transition": true, "execute": true, "cancel": true, "retry": true,
	"trigger": true, "start": true, "stop": true, "regenerate": true,
	"generate": true, "render": true, "schedule": true, "toggle": true,
	"merge": true, "replace": true, "clear": true, "insert": true, "append": true,
	"rename": true, "format": true, "install": true, "upgrade": true, "reset": true,
	"renew": true, "resolve": true, "confirm": true, "accept": true, "submit": true,
	"close": true, "backfill": true, "reindex": true, "bulk": true, "save": true,
	"upsert": true, "revert": true, "link": true, "provide": true, "rate": true,
	"skip": true, "ask": true, "transcreate": true, "translate": true, "scrape": true,
	"react": true, "duplicate": true, "load": true, "record": true, "apply": true,
	"patch": true, "put": true, "run": true, "request": true, "authenticate": true,
	"login": true, "logout": true, "sign": true, "pay": true, "buy": true, "order": true,
	"purchase": true, "bind": true, "unbind": true, "attach": true, "detach": true,
	"enable": true, "disable": true, "join": true, "leave": true, "connect": true,
	"disconnect": true, "mark": true, "assign": true, "unassign": true, "archive": true,
	"unarchive": true, "restore": true, "migrate": true, "sync": true, "commit": true,
	"push": true, "fork": true, "star": true, "pin": true, "unpin": true, "mute": true,
	"unmute": true, "block": true, "unblock": true, "subscribe": true, "unsubscribe": true,
	"notify": true, "reply": true, "forward": true, "draft": true, "tag": true,
	"untag": true, "label": true, "vote": true, "book": true,
	"reserve": true, "charge": true, "refund": true, "transfer": true, "withdraw": true,
	"deposit": true, "exec": true, "invoke": true, "call": true, "kill": true,
	"terminate": true, "restart": true, "reboot": true, "scale": true, "rollback": true,
	"rotate": true, "reveal": true, "impersonate": true, "elevate": true, "escalate": true,
}

// chromeFloorTools are the browser-extension tools that act inside a page or
// reach beyond reading it. Everything else on that server (navigate, read the
// page, find, list tabs) is left to the LLM judging domain and context.
var chromeFloorTools = map[string]bool{
	"computer": true, "form_input": true, "javascript_tool": true,
	"file_upload": true, "upload_image": true, "browser_batch": true,
	"gif_creator": true, "resize_window": true, "switch_browser": true,
	"select_browser": true, "read_network_requests": true,
	"read_console_messages": true, "read_local_storage": true,
	"read_session_storage": true, "read_cookies": true,
}

const chromeServerPrefix = "mcp__claude-in-chrome__"

// mcpWriteFloor reports whether a tool call must go to the permission prompt
// without consulting the LLM, with the reason.
func mcpWriteFloor(toolName string) (bool, string) {
	if !strings.HasPrefix(toolName, "mcp__") {
		return false, ""
	}
	if tool, ok := strings.CutPrefix(toolName, chromeServerPrefix); ok {
		if chromeFloorTools[tool] {
			return true, "browser tool that acts inside a page or reads its traffic: " + tool
		}
		return false, ""
	}
	action := toolName
	if i := strings.LastIndex(toolName, "__"); i >= 0 {
		action = toolName[i+2:]
	}
	for _, tok := range nameTokens(action) {
		if mcpWriteTokens[tok] {
			return true, "MCP tool name says it changes state or sends data (" + tok + "): " + action
		}
	}
	return false, ""
}

// nameTokens splits a tool name on _ and - and on camelCase boundaries,
// lowercased: "addOrEditJiraIssueComment" -> add or edit jira issue comment.
func nameTokens(s string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	rs := []rune(s)
	for i, r := range rs {
		switch {
		case r == '_' || r == '-' || r == ' ' || r == '.':
			flush()
		// A letter-digit boundary also splits: "delete1user" must not hide
		// the verb. Digit runs stay together ("v2").
		case len(cur) > 0 && unicode.IsDigit(r) != unicode.IsDigit(rs[i-1]) &&
			(unicode.IsLetter(r) || unicode.IsDigit(r)):
			flush()
			cur = append(cur, r)
		case unicode.IsUpper(r) && len(cur) > 0 &&
			(unicode.IsLower(rs[i-1]) || (i+1 < len(rs) && unicode.IsLower(rs[i+1]))):
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
	}
	flush()
	return out
}
