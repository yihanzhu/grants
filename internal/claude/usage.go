package claude

import (
	"os"
	"strings"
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
	keys, ok := match.ClaudeRuleKeys(parsed, base)
	if !ok || c.unmeasured(parsed) {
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
	entryFor := c.trustFor(dir)
	for _, p := range c.paths {
		f := c.facts[p]
		if entryFor(f.Cwd) != dir || !(after.IsZero() || !f.End.Before(after)) {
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
// holds sessions but no call of a tool family inside the window was recognized, the
// parser most likely no longer understands that family, so use of its rules is not
// measured: it would read "never used" for rules in daily use. A rule with a pattern
// needs a call whose command or path gave keys; a bare rule needs only the tool name.
func (c *collector) checkRecognized() {
	cutoff := c.env.Now.Add(-c.env.UnusedAfter).Unix()
	bash, files := match.ToolKey("Bash"), map[match.Key]bool{}
	for _, n := range match.ClaudeFileTools() {
		files[match.ToolKey(n)] = true
	}
	c.drift = driftState{seenTool: map[string]bool{}, seenDetail: map[string]bool{}, hit: map[string]bool{}, undated: map[string]bool{}, undatedHit: map[string]bool{}}
	for _, p := range c.paths {
		f := c.facts[p]
		// A transcript with a tool call that has no readable timestamp may be as recent as
		// any, so it counts as a session in the window, unless the file was last written
		// before the window. That call has no time, so it is not recognized as recent.
		undated := false
		if (f.End.IsZero() || f.End.Unix() >= cutoff) && modifiedSince(p, cutoff) {
			for _, call := range f.Calls {
				if call.Last == 0 {
					undated = true
					break
				}
			}
		}
		if f.End.Unix() < cutoff && !undated {
			continue
		}
		c.drift.sessions++
		for _, call := range f.Calls {
			if undated && call.Last == 0 {
				for _, k := range call.Keys {
					switch {
					case k == bash:
						c.drift.undated["Bash"] = true
					case files[k]:
						c.drift.undated["files"] = true
					}
				}
			}
			if call.Last <= cutoff { // the same boundary as unused() in core
				continue
			}
			for _, k := range call.Keys {
				fam := ""
				switch {
				case k == bash:
					fam = "Bash"
				case files[k]:
					fam = "files"
				default:
					continue
				}
				c.drift.seenTool[fam] = true
				if len(call.Keys) > 1 {
					c.drift.seenDetail[fam] = true
				}
			}
		}
	}
}

// driftState records what checkRecognized found, and which families were left unmeasured.
type driftState struct {
	sessions   int // sessions in the unused window
	seenTool   map[string]bool
	seenDetail map[string]bool
	hit        map[string]bool
	undated    map[string]bool // families with calls in a transcript that has no readable timestamp
	undatedHit map[string]bool
}

// unmeasured reports whether use of a rule cannot be measured because its tool family
// has no recognized call in a window that has sessions.
func (c *collector) unmeasured(r match.ClaudeRule) bool {
	fam := match.ClaudeToolFamily(r.Tool)
	if fam == "" {
		return false
	}
	if c.drift.undated[fam] {
		c.drift.undatedHit[fam] = true // some calls have no time, so no count is certain
		return true
	}
	if c.drift.sessions == 0 {
		return false
	}
	spec := strings.TrimSpace(r.Spec)
	seen := c.drift.seenDetail
	if !r.HasSpec || spec == "*" || spec == "" {
		seen = c.drift.seenTool
	}
	if seen[fam] {
		return false
	}
	c.drift.hit[fam] = true
	return true
}

// noteDrift adds one note for each tool family whose rules were left unmeasured.
func (c *collector) noteDrift() {
	days := int(c.env.UnusedAfter.Hours() / 24)
	for _, t := range []struct{ fam, what string }{{"Bash", "Bash commands"}, {"files", "file reads and edits"}} {
		if c.drift.undatedHit[t.fam] {
			c.note("warn", "Some Claude Code transcripts hold %s with no timestamp that grants can read, so use of those rules is not measured. Claude Code's transcript format may have changed.", t.what)
		}
		if c.drift.hit[t.fam] {
			c.note("warn", "Claude Code sessions from the last %d days hold no %s that grants recognizes, so use of those rules is not measured. Claude Code's transcript format may have changed.", days, t.what)
		}
	}
}

// modifiedSince reports whether a file was last written at or after the unix time cutoff.
// A file that cannot be examined counts as written inside the window.
func modifiedSince(path string, cutoff int64) bool {
	info, err := os.Stat(path)
	return err != nil || info.ModTime().Unix() >= cutoff
}
