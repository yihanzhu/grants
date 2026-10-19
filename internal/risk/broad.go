package risk

import (
	"fmt"

	"github.com/yihanzhu/grants/internal/model"
)

// BroadTrustMin is how many known projects make a trusted folder broad.
const BroadTrustMin = 3

// AssessBroadTrust raises the risk of a trusted folder that holds many projects. The
// caller counts the projects (Assess sees one grant at a time and cannot): other
// trusted folders and git repositories inside the folder. Trust does not pass down to
// a repository inside (both agents look up the exact folder, project root and repo
// root), but a session started in the folder works on everything below it. Codex
// trust there means write access without asking, so it is high. Claude Code still
// asks before most edits, so it is medium. Grants that are not trusted folders, and
// counts below BroadTrustMin, are left alone.
func AssessBroadTrust(g *model.Grant, projects int) {
	if g.Kind != model.KindTrust || projects < BroadTrustMin {
		return
	}
	v := verdict{level: g.Risk.Level, reasons: append([]string(nil), g.Risk.Reasons...), set: g.Risk.Level != ""}
	if g.Agent == model.Codex {
		v.add(model.RiskHigh, fmt.Sprintf("a session started here can edit all %d projects inside", projects))
	} else {
		v.add(model.RiskMedium, fmt.Sprintf("a session started here can read all %d projects inside", projects))
	}
	g.Risk = v.result()
}
