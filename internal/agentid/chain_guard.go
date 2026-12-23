package agentid

import "fmt"

// Chain denial codes (ideal-state P2.5 taxonomy). The code is carried in the
// denial reason so a receipt names which rule failed. No code maps to allow.
const (
	ChainErrAttenuation       = "AT-E001" // attenuation violation or unknown dimension
	ChainErrMissingParent     = "AT-E002" // missing or corrupt parent delegation
	ChainErrParentCycle       = "AT-E003" // parent-graph cycle
	ChainErrBudget            = "AT-E004" // budget race lost / over-budget
	ChainErrIndeterminate     = "AT-E005" // integer overflow or unit mismatch
	ChainErrRevoked           = "AT-E006" // revoked hop
	ChainErrExpired           = "AT-E007" // expired hop
	ChainErrDepth             = "AT-E008" // depth cap exceeded
	ChainErrStatusUnavailable = "AT-E009" // status unavailable for a hop
)

// chainGraphProblems checks the parent graph of one presented chain. The chain
// is ordered root first, so each hop's parent must be the hop before it; the
// first hop may name a parent outside the chain (a truncated chain) but never
// one inside it. Any revisit while walking parent pointers is a cycle - a DAG
// that reconverges to an ancestor counts as one - so malformed input cannot
// loop.
func chainGraphProblems(chain []Delegation) []string {
	problems := []string{}
	index := make(map[string]int, len(chain))
	for i, hop := range chain {
		if prior, ok := index[hop.ID]; ok {
			problems = append(problems, fmt.Sprintf(
				"%s: delegation %s appears at hops %d and %d; a reconverging parent graph is a cycle",
				ChainErrParentCycle, hop.ID, prior+1, i+1))
			continue
		}
		index[hop.ID] = i
	}
	parentOf := func(hop Delegation) string { return stringValue(hop.ParentDelegationID) }
	for i, hop := range chain {
		parent := parentOf(hop)
		switch {
		case parent == hop.ID:
			problems = append(problems, fmt.Sprintf(
				"%s: hop %d is its own parent", ChainErrParentCycle, i+1))
		case i == 0:
			if _, inside := index[parent]; inside && parent != "" {
				problems = append(problems, fmt.Sprintf(
					"%s: hop 1 names hop %d as parent; the chain does not start at a root",
					ChainErrParentCycle, index[parent]+1))
			}
		case parent == chain[i-1].ID:
			// Linked to the preceding hop.
		case parent == "":
			problems = append(problems, fmt.Sprintf(
				"%s: hop %d has no parent delegation id", ChainErrMissingParent, i+1))
		default:
			if _, inside := index[parent]; inside {
				problems = append(problems, fmt.Sprintf(
					"%s: hop %d parent %s reconverges to an ancestor", ChainErrParentCycle, i+1, parent))
			} else {
				problems = append(problems, fmt.Sprintf(
					"%s: hop %d parent %s is not in the presented chain", ChainErrMissingParent, i+1, parent))
			}
		}
	}
	// Exhaustive walk with one colour per node: white unseen, grey on the
	// current path, black settled. A grey revisit is a cycle and every node is
	// settled once, so the walk is linear and always terminates.
	color := make(map[string]int, len(chain))
	for i := range chain {
		if color[chain[i].ID] != 0 {
			continue
		}
		path := []string{}
		id := chain[i].ID
		for color[id] == 0 {
			color[id] = 1
			path = append(path, id)
			next, ok := index[parentOf(chain[index[id]])]
			if !ok {
				id = ""
				break
			}
			id = chain[next].ID
		}
		if id != "" && color[id] == 1 {
			problems = append(problems, fmt.Sprintf(
				"%s: the parent graph from hop %d revisits %s (cycle)",
				ChainErrParentCycle, i+1, id))
		}
		for _, hopID := range path {
			color[hopID] = 2
		}
	}
	return problems
}
