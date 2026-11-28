package main

// cmdReplay replaces the old stub (which just aliased explain).
//
// It reads decisions.jsonl, filters to Continue verdicts (commands the guard
// forwarded to the user) in the given time window, re-runs each through the
// current engine (deterministic tiers + existing verdict cache, NO new LLM
// calls), then reports how many would now be auto-handled — the improvement
// metric for systematic rule development.
//
//	claude-guard replay [--since 7d] [--session <id>] [--limit N] [--verbose]
//	                    [--dry] [--sample N] [--include-allowed]
//
// --dry replays against tiers 1 and 2 only: no verdict cache, no legacy
// list, no freeze, no release lock, no LLM. Nothing is read besides the
// decision log and nothing is written. Use it to measure what a rule
// change alone does.
//
// --sample N prints N randomly chosen commands that would now be allowed
// by tier 2 (instant_allow), redacted and truncated, for eyeballing.
//
// --include-allowed also replays the window's historical instant_allow
// decisions and reports those the current engine no longer allows, so a
// tightening shows up next to the improvement it was traded for.
//
// The decision log stores commands already redacted (<REDACTED-UUID> and
// friends). Those placeholders would parse as shell redirections, so the
// replay swaps each one for an inert literal of the same shape first.
//
// Output sections:
//   - Summary: total replayed, would-now-allow (improvement %), still-continue, regressions
//   - Tier breakdown: which tier handles the newly-auto-allowed commands
//   - Regressions: any historical Continue that would now be Deny (new block rule too broad)
//   - Sample commands: top examples from each outcome category

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/RobinUS2/claude-guard/internal/cache"
	"github.com/RobinUS2/claude-guard/internal/config"
	"github.com/RobinUS2/claude-guard/internal/engine"
	"github.com/RobinUS2/claude-guard/internal/legacy"
	clog "github.com/RobinUS2/claude-guard/internal/log"
	"github.com/RobinUS2/claude-guard/internal/redact"
)

// sinceFlag is a time.Duration flag that also accepts whole days ("7d").
type sinceFlag struct{ d *time.Duration }

func (s sinceFlag) String() string {
	if s.d == nil {
		return ""
	}
	return s.d.String()
}

// Set reuses the dashboard's parser (Go duration or "7d").
func (s sinceFlag) Set(v string) error {
	d := parseSince(v, -1)
	if d < 0 {
		return fmt.Errorf("invalid duration %q (want e.g. 24h or 7d)", v)
	}
	*s.d = d
	return nil
}

func cmdReplay(args []string) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	since := 7 * 24 * time.Hour
	var opts replayOptions
	var pathOverride string
	fs.Var(sinceFlag{&since}, "since", "replay decisions from the last N (e.g. 24h, 7d)")
	fs.StringVar(&opts.session, "session", "", "replay only decisions from this session ID (prefix match)")
	fs.IntVar(&opts.limit, "limit", 2000, "max Continue decisions to replay; 0 = no limit (can be slow on large logs)")
	fs.BoolVar(&opts.verbose, "verbose", false, "print each replayed decision")
	fs.StringVar(&pathOverride, "path", "", "override decisions log path")
	fs.BoolVar(&opts.dry, "dry", false, "tiers 1 and 2 only: no cache, no legacy list, no freeze/lock, no LLM, no writes")
	fs.IntVar(&opts.sample, "sample", 0, "print N random newly-instant-allowed commands (redacted, truncated)")
	fs.BoolVar(&opts.includeAllowed, "include-allowed", false, "also replay historical instant_allow decisions and report those no longer allowed")
	fs.BoolVar(&opts.why, "why", false, "for still-prompting && / || / ; chains, count what blocks the compound allow")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg := config.Default()
	paths := clog.DefaultPaths(cfg.Log.Dir)
	logPath := paths.Decisions
	if pathOverride != "" {
		logPath = pathOverride
	}

	// Engine: deterministic tiers + existing LLM verdict cache. No new LLM
	// calls (LLM=nil). This measures: "of historical user prompts, how many
	// would now be handled by the rule set + accumulated cache?"
	//
	// Note: ProjectConfigLoader is intentionally nil — replay uses the global
	// rule set, not per-project .claude-guard.yml overrides (those vary by cwd).
	// Note: Store (session cache) is intentionally nil — replay simulates fresh
	// sessions, not the current live session state.
	engOpts := engine.Options{Config: cfg}
	if !opts.dry {
		engOpts.Legacy, _ = legacy.Load(defaultLegacyPath())
		engOpts.Cache = cache.New(defaultCacheRoot() + "/verdicts")
	}
	eng := engine.NewWithOptions(engOpts)

	opts.cutoff = time.Now().Add(-since)
	result := runReplayOpts(logPath, opts, eng)
	printReplayResult(result, since)
	return 0
}

// replayOptions selects and shapes a replay run.
type replayOptions struct {
	cutoff         time.Time
	session        string
	limit          int
	verbose        bool
	dry            bool
	sample         int
	includeAllowed bool
	why            bool
	seed           int64 // sample shuffle seed; 0 = time-based
}

// replayResult holds the aggregate outcome of a replay run.
type replayResult struct {
	total       int
	wouldAllow  int
	stillCont   int
	nowDeny     int // regressions: new block rule fires on something previously shown to user
	byTier      map[string]int
	byRule      map[string]int // instant_allow rule for newly-allowed commands
	regressions []replayEntry
	samples     []replayEntry // representative examples, capped
	newInstant  []replayEntry // every newly instant_allow'd command, for --sample
	sampleN     int

	// --include-allowed
	allowedTotal   int
	tightened      int
	tightenedBy    map[string]int // historical rule → count no longer allowed
	tightenedCases []replayEntry

	// --why: still-prompting && / || / ; chains, by what blocks the compound allow
	whyBuckets  map[string]int
	whyExamples map[string][]string
}

// addWhy counts a --why bucket and keeps its first two examples.
func (r *replayResult) addWhy(bucket, cmd string) {
	r.whyBuckets[bucket]++
	if len(r.whyExamples[bucket]) < 2 {
		r.whyExamples[bucket] = append(r.whyExamples[bucket], cmd)
	}
}

// whyBucket turns "segment 3 `make test 2>&1`: no tier 2 rule allows it"
// into "no tier 2 rule allows it: make" so similar failures group.
func whyBucket(why string) string {
	reason, text := why, ""
	if i := strings.Index(why, "`: "); i >= 0 {
		reason = why[i+3:]
		if j := strings.Index(why, "`"); j >= 0 && j < i {
			text = why[j+1 : i]
		}
	}
	if f := strings.Fields(text); len(f) > 0 {
		head := f[0]
		if k := strings.IndexByte(head, '='); k > 0 {
			head = head[:k] + "="
		}
		// Subcommand CLIs: keep the verb, it is what decides.
		switch head {
		case "cd":
			// Keep the first two path components of the target.
			if len(f) > 1 {
				parts := strings.SplitN(strings.Trim(f[1], `"'`), "/", 4)
				head += " " + strings.Join(parts[:min(3, len(parts))], "/")
			}
		case "git", "gh", "go", "gcloud", "npm", "make", "docker", "taufinity":
			for _, w := range f[1:] {
				if !strings.HasPrefix(w, "-") {
					head += " " + w
					break
				}
			}
		}
		return reason + ": " + truncLong(head, 30)
	}
	return reason
}

type replayEntry struct {
	rec     *clog.ReadRecord
	newTier string
	newRule string
}

// runReplay keeps the original call shape used by the tests.
func runReplay(logPath string, cutoff time.Time, sessionFilter string, limit int, verbose bool, eng *engine.Engine) replayResult {
	return runReplayOpts(logPath, replayOptions{cutoff: cutoff, session: sessionFilter, limit: limit, verbose: verbose}, eng)
}

// logPlaceholders maps the decision log's redaction placeholders to inert
// literals of the same shape, so a logged command parses as it originally
// did (a bare <REDACTED-UUID> would read as two redirections).
var logPlaceholders = strings.NewReplacer(
	"<REDACTED-UUID>", "00000000-0000-4000-8000-000000000000",
	"<REDACTED-EMAIL>", "user@example.invalid",
	"<REDACTED-IPV4>", "192.0.2.1",
	"<REDACTED-API-KEY>", "REDACTEDAPIKEY",
	"<REDACTED-BEARER>", "REDACTEDBEARER",
	"<REDACTED-PASSWORD>", "REDACTEDPASSWORD",
	"<REDACTED-SECRET>", "REDACTEDSECRET",
	"<REDACTED-TOKEN>", "REDACTEDTOKEN",
)

func runReplayOpts(logPath string, o replayOptions, eng *engine.Engine) replayResult {
	f, err := os.Open(logPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "replay: open %s: %v\n", logPath, err)
		return replayResult{}
	}
	defer f.Close()

	res := replayResult{byTier: map[string]int{}, byRule: map[string]int{}, tightenedBy: map[string]int{}, whyBuckets: map[string]int{}, whyExamples: map[string][]string{}, sampleN: o.sample}
	sampleCap := 10 // per-category examples shown in output

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 1<<16), 1<<22)

	for scanner.Scan() {
		var rec clog.ReadRecord
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
			continue
		}
		if rec.Msg != clog.MsgDecision || rec.ToolName != "Bash" {
			continue
		}
		wasContinue := strings.EqualFold(rec.Verdict, "continue")
		wasInstant := strings.EqualFold(rec.Verdict, "allow") && rec.Tier == "instant_allow"
		if !wasContinue && !(o.includeAllowed && wasInstant) {
			continue
		}
		if ts, err := time.Parse(time.RFC3339Nano, rec.Time); err != nil || ts.Before(o.cutoff) {
			continue
		}
		if o.session != "" && !strings.HasPrefix(rec.SessionID, o.session) {
			continue
		}
		if wasContinue && o.limit > 0 && res.total >= o.limit {
			continue
		}

		input := engine.Input{
			ToolName:    rec.ToolName,
			Command:     logPlaceholders.Replace(rec.Command),
			Description: rec.Description,
			CWD:         rec.CWD,
			SessionID:   rec.SessionID,
			ToolUseID:   rec.ToolUseID,
			AgentID:     rec.AgentID,
			AgentType:   rec.AgentType,
		}
		out := eng.Decide(input)
		recCopy := rec
		entry := replayEntry{rec: &recCopy, newTier: out.Tier, newRule: out.Rule}

		if wasInstant {
			res.allowedTotal++
			if out.Verdict != engine.Allow {
				res.tightened++
				res.tightenedBy[rec.Rule]++
				res.tightenedCases = append(res.tightenedCases, entry)
				if o.why {
					w := eng.CompoundWhy(input)
					if w == "" {
						w = "not an && / || / ; chain; now " + out.Tier + " " + out.Rule
					}
					res.addWhy("(was allowed) "+whyBucket(w), rec.Command)
				}
			}
			continue
		}

		res.total++
		switch out.Verdict {
		case engine.Allow:
			res.wouldAllow++
			res.byTier[out.Tier]++
			if out.Tier == "instant_allow" {
				res.byRule[out.Rule]++
				res.newInstant = append(res.newInstant, entry)
			}
			if len(res.samples) < sampleCap*3 { // collect more, trim later
				res.samples = append(res.samples, entry)
			}
			if o.verbose {
				fmt.Printf("  ✓ [%-14s] %s\n", out.Tier, displayCommand(rec.Command, 80))
			}
		case engine.Deny:
			res.nowDeny++
			res.regressions = append(res.regressions, entry)
			if o.verbose {
				fmt.Printf("  ! [REGRESSION  ] %s  → deny(%s)\n", displayCommand(rec.Command, 70), out.Rule)
			}
		default: // still Continue
			res.stillCont++
			if o.why {
				if w := eng.CompoundWhy(input); w != "" {
					res.addWhy(whyBucket(w), rec.Command)
				}
			}
			if o.verbose {
				fmt.Printf("  - [still prompt ] %s\n", displayCommand(rec.Command, 80))
			}
		}
	}

	if o.sample > 0 && len(res.newInstant) > 0 {
		seed := o.seed
		if seed == 0 {
			seed = time.Now().UnixNano()
		}
		rng := rand.New(rand.NewSource(seed))
		rng.Shuffle(len(res.newInstant), func(i, j int) {
			res.newInstant[i], res.newInstant[j] = res.newInstant[j], res.newInstant[i]
		})
	}
	return res
}

// displayCommand redacts a command for terminal output and keeps it on
// one line. The log is already redacted; this runs the redactor again so
// nothing that slipped past the writer is printed.
func displayCommand(cmd string, n int) string {
	s := redact.Apply(cmd)
	s = strings.ReplaceAll(s, "\n", " ⏎ ")
	s = strings.Join(strings.Fields(s), " ")
	return truncLong(s, n)
}

func printReplayResult(r replayResult, since time.Duration) {
	fmt.Printf("replay — historical Continue decisions vs current engine (last %s)\n", since)
	fmt.Println("  (global rules + LLM cache only; per-project .claude-guard.yml not applied)")
	fmt.Println()

	if r.total == 0 {
		fmt.Println("  no Continue decisions found in this window")
		fmt.Println("  hint: try --since 30d or check --path")
		return
	}

	improvePct := 0.0
	if r.total > 0 {
		improvePct = float64(r.wouldAllow) / float64(r.total) * 100
	}

	fmt.Printf("  replayed:     %d historical user-prompts\n", r.total)
	fmt.Printf("  would allow:  %d  (%.1f%% improvement — no longer needs user prompt)\n", r.wouldAllow, improvePct)
	fmt.Printf("  still prompt: %d  (%.1f%% — still needs user approval)\n", r.stillCont, float64(r.stillCont)/float64(r.total)*100)
	if r.nowDeny > 0 {
		fmt.Printf("  REGRESSIONS:  %d  (new block rule fires on previously-shown commands!)\n", r.nowDeny)
	}

	if r.wouldAllow > 0 {
		fmt.Println()
		fmt.Println("  tier breakdown (what would handle the newly-auto-approved):")
		for _, t := range sortedCounts(r.byTier) {
			pct := float64(t.v) / float64(r.wouldAllow) * 100
			fmt.Printf("    %-22s %4d  (%4.1f%% of improvements)\n", t.k, t.v, pct)
		}
		if len(r.byRule) > 0 {
			fmt.Println("  instant_allow rule breakdown:")
			for _, t := range sortedCounts(r.byRule) {
				fmt.Printf("    %-30s %4d\n", t.k, t.v)
			}
		}
	}

	if r.allowedTotal > 0 {
		fmt.Println()
		fmt.Printf("  previously instant_allow: %d replayed, %d no longer allowed (%.1f%%)\n",
			r.allowedTotal, r.tightened, float64(r.tightened)/float64(r.allowedTotal)*100)
		for _, t := range sortedCounts(r.tightenedBy) {
			fmt.Printf("    was %-26s %4d\n", t.k, t.v)
		}
		for i, e := range r.tightenedCases {
			if i >= 10 {
				fmt.Printf("    ... and %d more\n", len(r.tightenedCases)-10)
				break
			}
			fmt.Printf("    - [was %s] %s\n", e.rec.Rule, displayCommand(e.rec.Command, 110))
		}
	}

	if len(r.whyBuckets) > 0 {
		fmt.Println()
		fmt.Println("  still-prompting && / || / ; chains, by what blocks them (top 40, with examples):")
		for i, t := range sortedCounts(r.whyBuckets) {
			if i >= 40 {
				break
			}
			fmt.Printf("    %4d  %s\n", t.v, t.k)
			for _, ex := range r.whyExamples[t.k] {
				fmt.Printf("            e.g. %s\n", displayCommand(ex, 110))
			}
		}
	}

	if len(r.regressions) > 0 {
		fmt.Println()
		fmt.Println("  REGRESSIONS (commands that would now be Denied — review these rules):")
		for i, e := range r.regressions {
			if i >= 10 {
				fmt.Printf("    ... and %d more\n", len(r.regressions)-10)
				break
			}
			fmt.Printf("    rule=%-30s  %s\n", e.newRule, displayCommand(e.rec.Command, 70))
		}
	}

	if r.sampleN > 0 && len(r.newInstant) > 0 {
		fmt.Println()
		fmt.Printf("  random sample of newly instant_allow'd commands (%d of %d, redacted):\n", min(r.sampleN, len(r.newInstant)), len(r.newInstant))
		for i, e := range r.newInstant {
			if i >= r.sampleN {
				break
			}
			fmt.Printf("    %2d. [%s] %s\n", i+1, e.newRule, displayCommand(e.rec.Command, 160))
		}
	} else if len(r.samples) > 0 {
		fmt.Println()
		fmt.Println("  sample improvements (commands that would no longer prompt user):")
		seen := map[string]bool{}
		shown := 0
		for _, e := range r.samples {
			key := e.newTier + ":" + truncLong(e.rec.Command, 60)
			if seen[key] || shown >= 12 {
				continue
			}
			seen[key] = true
			shown++
			fmt.Printf("    ✓ [%-16s] %s\n", e.newTier, displayCommand(e.rec.Command, 72))
		}
	}

	fmt.Println()
	if improvePct >= 20 {
		fmt.Printf("  improvement: significant (%.1f%% of historical prompts eliminated)\n", improvePct)
	} else if improvePct >= 5 {
		fmt.Printf("  improvement: moderate (%.1f%%)\n", improvePct)
	} else if improvePct > 0 {
		fmt.Printf("  improvement: small (%.1f%%) — consider adding rules for the still-prompt commands\n", improvePct)
	} else {
		fmt.Println("  improvement: none — historical prompts unchanged by current rule set")
		fmt.Println("  hint: run with --verbose to see what commands still need approval")
	}
}

type countKV struct {
	k string
	v int
}

func sortedCounts(m map[string]int) []countKV {
	out := make([]countKV, 0, len(m))
	for k, v := range m {
		out = append(out, countKV{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].v != out[j].v {
			return out[i].v > out[j].v
		}
		return out[i].k < out[j].k
	})
	return out
}

func defaultCacheRoot() string {
	home, _ := os.UserHomeDir()
	root := home + "/.cache/claude-guard"
	if xdg := os.Getenv("XDG_CACHE_HOME"); xdg != "" {
		root = xdg + "/claude-guard"
	}
	return root
}
