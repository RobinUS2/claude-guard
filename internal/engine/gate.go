package engine

import (
	"context"
	"time"

	"github.com/RobinUS2/claude-guard/internal/config"
	"github.com/RobinUS2/claude-guard/internal/freeze"
	"github.com/RobinUS2/claude-guard/internal/lock"
	"github.com/RobinUS2/claude-guard/internal/rules"
	"github.com/RobinUS2/claude-guard/internal/shellparse"
)

// preAllowGate runs every tier that may stop a command before tier 2 can
// allow it: tier 1 block, 1.5 release freeze, 1.55 release lock, 1.56
// always-ask and 1.6 ask-reminder, in that order. It returns true when one
// of them decided; out then carries the verdict (the caller records and
// returns it). When it returns false, out.Shadow may still hold a
// shadow-mode tier-1 or ask-reminder match.
//
// cwd scopes the freeze and release-lock lookups. The whole command uses
// the hook's cwd; a compound segment uses the directory its preceding
// `cd` segments moved to, so `cd <frozen repo> && <deploy>` is judged
// against the repo it actually runs in.
func (e *Engine) preAllowGate(parsed *shellparse.Parsed, cwd string, start time.Time, out *Output) bool {
	// Tier 1: BLOCK (first, unconditional)
	for _, r := range e.cfg.InstantBlock {
		if v, reason := r.Eval(parsed); v == rules.Match {
			out.Shadow.Tier1Rule = r.Name()
			out.Shadow.Tier1Reason = reason
			if !e.cfg.ShadowMode {
				out.Verdict = Deny
				out.Tier = "instant_block"
				out.Rule = r.Name()
				out.Reason = reason
				out.Hint = config.DefaultRewriteHints()[r.Name()]
				out.Latency = time.Since(start)
				return true
			}
			// Shadow mode: log the would-have-blocked and continue to tier 2.
			break
		}
	}

	// Tier 1.5: RELEASE FREEZE (conditional block).
	// Runs AFTER the unconditional deny rules — a genuine security block
	// (rm -rf /, etc.) must hard-DENY and never be downgraded to a freeze
	// ASK — but BEFORE tier-2 allow and the cache, so a frozen deploy is
	// never auto-approved or served a stale allow. Enforces regardless of
	// shadow mode (D3): a freeze is an explicit operator action, not a
	// heuristic that needs a bake-in period.
	if len(e.freeze) > 0 {
		if fout := e.evalFreeze(parsed, cwd, start); fout.Action != freeze.Pass {
			out.Rule = "freeze:" + fout.Rule
			out.Reason = fout.Reason
			out.Tier = "freeze"
			out.Shadow.Tier1Rule = out.Rule
			out.Shadow.Tier1Reason = fout.Reason
			switch fout.Action {
			case freeze.Deny:
				out.Verdict = Deny
			case freeze.Ask:
				out.Verdict = Ask
			}
			out.Latency = time.Since(start)
			return true
		}
	}

	// Tier 1.55: RELEASE LOCK HINT (conditional ask).
	// Sibling to Tier 1.5, but always active — unlike freeze it never needs
	// to be manually armed. Hints that someone else appears to be releasing
	// prod/staging right now (see cto-as-a-service/scripts/release-lock.sh).
	// Never denies: a stale/orphaned lock must never be able to hard-block a
	// real release with no way through, so this only ever surfaces Ask.
	// Runs after freeze (a real operator-armed freeze always wins) and
	// before the ask-reminder nudge and Tier 2 allow, so a lock-matched
	// command is never auto-approved out from under this hint.
	if e.lockChecker != nil {
		if lout := e.evalLock(context.Background(), parsed, cwd, start); lout.Action == lock.Ask {
			out.Rule = "release-lock:" + lout.Rule
			out.Reason = lout.Reason
			out.Tier = "release_lock"
			out.Shadow.Tier1Rule = out.Rule
			out.Shadow.Tier1Reason = lout.Reason
			out.Verdict = Ask
			out.Latency = time.Since(start)
			return true
		}
	}

	// Tier 1.56: ALWAYS-ASK (forced prompt, every mode).
	// Sits after block/freeze/lock (those still win) and before the
	// ask-reminder, tier 2, cache, LLM and legacy tiers, none of which can
	// therefore turn a matched command into an auto-approval. Enforced even
	// in shadow mode: these rules exist because an auto-approval already
	// caused an incident. Never denies.
	for _, r := range e.cfg.AlwaysAsk {
		if v, reason := r.Eval(parsed); v == rules.Match {
			out.Rule = r.Name()
			out.Reason = reason
			out.Tier = "always_ask"
			out.Shadow.Tier1Rule = out.Rule
			out.Shadow.Tier1Reason = reason
			out.Verdict = Ask
			out.Latency = time.Since(start)
			return true
		}
	}

	// Tier 1.6: ASK REMINDER (soft "last resort" nudge).
	// Runs AFTER unconditional block + freeze (a real security deny always
	// wins) but BEFORE Tier 2 allow and the cache, so a command that would
	// otherwise auto-approve (e.g. a `make …-pg-…` wrapper) still surfaces the
	// permission dialog with a reason + hint. Enforced regardless of shadow
	// mode? No — it is a nudge, not a security control, so honour shadow mode:
	// in shadow the would-have-asked is recorded and the pipeline continues.
	if out.Shadow.Tier1Rule == "" {
		for _, r := range e.cfg.AskReminder {
			if v, reason := r.Eval(parsed); v == rules.Match {
				out.Shadow.Tier1Rule = r.Name()
				out.Shadow.Tier1Reason = reason
				if !e.cfg.ShadowMode {
					out.Verdict = Ask
					out.Tier = "ask_reminder"
					out.Rule = r.Name()
					out.Reason = reason
					out.Hint = preferAPIHint
					if h, ok := config.DefaultAskReminderHints()[r.Name()]; ok {
						out.Hint = h
					}
					out.Latency = time.Since(start)
					return true
				}
				break
			}
		}
	}
	return false
}
