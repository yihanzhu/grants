package claude

import (
	"time"

	"github.com/yihanzhu/grants/internal/fsx"
	"github.com/yihanzhu/grants/internal/match"
	"github.com/yihanzhu/grants/internal/model"
)

// ruleUsage counts how often history matched a rule: transcripts whose working folder
// is inside project (all of them when project is empty) and that ended after the grant
// was made. Known is false for rules whose wildcards cannot be turned into keys.
func (c *collector) ruleUsage(rule string, base match.RuleBase, project string, after time.Time) model.Usage {
	u := model.Usage{Since: c.oldest}
	parsed := match.ParseClaudeRule(rule)
	if c.unrecognized[match.ClaudeToolFamily(parsed.Tool)] {
		return u
	}
	keys, ok := match.ClaudeRuleKeys(parsed, base)
	if !ok {
		return u
	}
	u.Known = true
	var last int64
	for _, p := range c.paths {
		f := c.facts[p]
		if !c.countable(f, project, after) {
			continue
		}
		// One tool call can match several keys of a rule, so take the largest count.
		var n int32
		for _, k := range keys {
			use := c.usage[p][k]
			n = max(n, use.Count)
			last = max(last, use.Last)
		}
		u.Count += int(n)
	}
	if last > 0 {
		u.Last = time.Unix(last, 0)
	}
	return u
}

// trustUsage counts the sessions that ran in a trusted folder and finds the latest one.
func (c *collector) trustUsage(dir string, after time.Time) model.Usage {
	u := model.Usage{Known: true, Since: c.oldest}
	sessions := map[string]bool{}
	for _, p := range c.paths {
		f := c.facts[p]
		if !c.countable(f, dir, after) {
			continue
		}
		id := f.SessionID
		if id == "" {
			id = p
		}
		sessions[id] = true
		if f.End.After(u.Last) {
			u.Last = f.End
		}
	}
	u.Count = len(sessions)
	return u
}

func (c *collector) countable(f *TranscriptFacts, project string, after time.Time) bool {
	if project != "" && !fsx.Within(f.Cwd, project) {
		return false
	}
	return after.IsZero() || !f.End.Before(after)
}

// checkRecognized looks for a format change in the transcripts. When the unused window
// holds sessions but no call of a tool family was recognized in them, the parser most
// likely no longer understands that family, so use of its rules is not measured: it
// would read "never used" for rules in daily use. A Bash call counts as recognized only
// when its command gave keys, and a file tool call only when its path did.
func (c *collector) checkRecognized() {
	cutoff := c.env.Now.Add(-c.env.UnusedAfter)
	bash, files := match.ToolKey("Bash"), map[match.Key]bool{}
	for _, n := range []string{"Read", "Glob", "Grep", "LS", "Edit", "Write", "MultiEdit", "NotebookEdit"} {
		files[match.ToolKey(n)] = true
	}
	sessions := 0
	seen := map[string]bool{}
	for _, p := range c.paths {
		f := c.facts[p]
		if f.End.Before(cutoff) {
			continue
		}
		sessions++
		for _, call := range f.Calls {
			if len(call.Keys) < 2 {
				continue // only the tool name: no detail was recognized
			}
			for _, k := range call.Keys {
				switch {
				case k == bash:
					seen["Bash"] = true
				case files[k]:
					seen["files"] = true
				}
			}
		}
	}
	if sessions == 0 {
		return
	}
	c.unrecognized = map[string]bool{}
	for _, t := range []struct{ fam, what string }{{"Bash", "Bash commands"}, {"files", "file reads and edits"}} {
		fam, what := t.fam, t.what
		if !seen[fam] {
			c.unrecognized[fam] = true
			c.note("warn", "Claude Code sessions from the last %d days hold no %s that grants recognizes, so use of those rules is not measured. Claude Code's transcript format may have changed.", int(c.env.UnusedAfter.Hours()/24), what)
		}
	}
}
